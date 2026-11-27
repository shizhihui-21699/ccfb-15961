package proxy

import (
	"context"
	"log/slog"
	"net"
	"net/netip"

	"radguard/internal/detect"
	"radguard/internal/radius"
	"radguard/internal/table"
)

// handleAcct is the accounting fast path. Billing traffic must not be blocked
// by authentication-policy decisions: a dropped Accounting-Request means
// missing session records and wrong invoices. Therefore:
//
//   - malformed frames and unknown NASes are still dropped (no safe secret to
//     validate or sign with),
//   - missing/invalid MA and heuristic findings are recorded but never block,
//   - the packet is re-originated with a fresh RFC 2866 authenticator and
//     forwarded without any policy-driven delay.
func (s *Server) handleAcct(ctx context.Context, conn *net.UDPConn, l *leg,
	addr netip.Addr, src *net.UDPAddr, p *radius.Packet, raw []byte) {

	secret, ok := s.cfg.NASFor(addr)
	if !ok {
		s.metrics.Inc("radguard_unknown_nas_dropped_total")
		s.log.Warn("accounting from unknown NAS, dropping", slog.String("src", addr.String()))
		return
	}
	downSecret := []byte(secret)

	// RFC 2866 request authenticator check. MD5-weak, but cheap and catches
	// wrong-secret misconfiguration immediately.
	if !radius.VerifyAccountingRequest(p, downSecret) {
		s.log.Warn("accounting request authenticator mismatch",
			slog.String("src", addr.String()), slog.Int("identifier", int(p.Identifier)))
	}

	// MA is advisory on the accounting leg for legacy NASes; log only.
	if p.Has(radius.AttrMessageAuthenticator) {
		if err := radius.VerifyMessageAuthenticator(p, downSecret); err != nil {
			if err == radius.ErrNoMessageAuthenticator {
				s.metrics.Inc("radguard_ma_missing_total")
			} else {
				s.metrics.Inc("radguard_ma_failed_total")
				s.log.Warn("accounting Message-Authenticator invalid (forwarding anyway)",
					slog.String("src", addr.String()))
			}
		} else {
			s.metrics.Inc("radguard_ma_verified_total")
		}
	} else {
		s.metrics.Inc("radguard_ma_missing_total")
	}

	for _, f := range detect.Inspect(p, detect.DirDownstream) {
		s.reportFinding(addr, f)
	}

	entry, isRetransmit, err := l.sessions.LookupOrCreate(addr, p.Identifier, raw)
	if err != nil {
		// Ambiguous reuse: forwarding would risk duplicate accounting records
		// under one ID, which corrupts billing more than a drop; the NAS will
		// retransmit with a fresh identifier if needed.
		s.metrics.Inc("radguard_id_reuse_dropped_total")
		s.log.Warn("accounting identifier reuse under live session, dropping",
			slog.String("src", addr.String()))
		return
	}
	if isRetransmit {
		s.metrics.Inc("radguard_retransmits_total")
		if entry.Completed && entry.Response != nil {
			_, _ = conn.WriteToUDP(entry.Response, src)
		}
		// In-flight retransmit mirrors the auth path: upstream retry loop
		// already owns retransmission toward the server.
		return
	}

	upID, err := l.allocator.Alloc()
	if err != nil {
		s.log.Error("accounting upstream identifier exhaustion", slog.Any("err", err))
		return
	}
	l.sessions.SetUpstreamID(addr, p.Identifier, upID)
	l.sessions.SetSecret(addr, p.Identifier, downSecret)

	upstream, upRaw, err := s.buildUpstreamRequest(p, upID, l, downSecret)
	if err != nil {
		l.allocator.Free(upID)
		l.sessions.Delete(addr, p.Identifier)
		s.log.Error("building upstream accounting request failed", slog.Any("err", err))
		return
	}

	resp, _, err := l.client.Exchange(ctx, upstream, upRaw, s.cfg.UpstreamRetries)
	if err != nil {
		s.metrics.Inc("radguard_upstream_timeouts_total")
		l.allocator.Free(upID)
		l.sessions.Delete(addr, p.Identifier)
		s.log.Warn("upstream accounting exchange failed", slog.Any("err", err))
		return
	}

	if out := s.rewriteAcctResponse(conn, src, entry, upstream, resp, downSecret); out != nil {
		l.sessions.Complete(addr, p.Identifier, out)
		s.metrics.Inc("radguard_acct_responses_total")
	}
}

// rewriteAcctResponse re-identifies and re-signs an Accounting-Response for
// the NAS leg. No policy synthesis happens here — accounting responses are
// either valid and relayed, or the request is left for NAS retransmission.
func (s *Server) rewriteAcctResponse(conn *net.UDPConn, src *net.UDPAddr,
	entry *table.Entry, upReq, resp *radius.Packet, downSecret []byte) []byte {

	sp, ok := s.acct.client.(secretProvider)
	if !ok {
		return nil
	}
	if !radius.VerifyResponseAuthenticator(resp, upReq.Authenticator, sp.Secret()) {
		s.log.Error("accounting response authenticator invalid; leaving to NAS retransmit")
		return nil
	}

	out := resp.Clone()
	out.Identifier = entry.DownstreamID
	if *s.cfg.StripProxyState {
		out.RemoveAll(radius.AttrProxyState)
	}
	if s.cfg.InjectMADownstream || out.Has(radius.AttrMessageAuthenticator) {
		out = radius.SignMessageAuthenticator(out, downSecret)
	}
	// The response authenticator is keyed to the NAS's original request
	// authenticator, which the entry preserves implicitly: it never mutated
	// the downstream packet. Recover it from the raw request header.
	if len(entry.LastRequest) < radius.HeaderSize {
		return nil
	}
	var downReqAuth [16]byte
	copy(downReqAuth[:], entry.LastRequest[4:20])

	auth := radius.ResponseAuthenticator(out, downReqAuth, downSecret)
	out.Authenticator = auth
	raw, err := radius.Encode(out, auth)
	if err != nil {
		s.log.Error("encoding accounting response", slog.Any("err", err))
		return nil
	}
	if _, err := conn.WriteToUDP(raw, src); err != nil {
		s.log.Warn("writing accounting response", slog.Any("err", err))
		return nil
	}
	return raw
}
