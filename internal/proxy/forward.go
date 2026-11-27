package proxy

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"

	"radguard/internal/detect"
	"radguard/internal/radius"
	"radguard/internal/table"
)

// buildUpstreamRequest terminates the downstream RADIUS hop and originates a
// fresh one toward the server. Every security-relevant field that depends on
// a hop's shared secret or authenticator is recomputed here.
func (s *Server) buildUpstreamRequest(p *radius.Packet, upID uint8, l *leg, downSecret []byte) (*radius.Packet, []byte, error) {
	up := p.Clone()
	up.Identifier = upID

	sp, ok := l.client.(secretProvider)
	if !ok {
		// All built-in clients implement Secret(); guard against test fakes.
		return nil, nil, errors.New("proxy: upstream client does not expose its secret")
	}
	upSecret := sp.Secret()

	// 1. Fresh, unpredictable request authenticator for this hop.
	reqAuth, err := radius.NewRequestAuthenticator()
	if err != nil {
		return nil, nil, err
	}
	up.Authenticator = reqAuth

	// 2. User-Password (PAP) is bound to the request authenticator; re-encrypt
	// against the new authenticator and the upstream secret. CHAP cannot be
	// re-hashed by a proxy (its challenge response is end-to-end), so it is
	// forwarded unchanged and remains verifiable by the server.
	if pw, present := p.First(radius.AttrUserPassword); present {
		dec := radius.DecryptUserPassword([16]byte(pw), p.Authenticator, downSecret)
		re := radius.EncryptUserPassword([16]byte(dec), reqAuth, upSecret)
		up.RemoveAll(radius.AttrUserPassword)
		up.Add(radius.AttrUserPassword, re)
	}

	// 3. Proxy-State on a direct NAS->proxy leg is collision material, not a
	// real chain marker. Strip before forwarding; detector already logged it.
	if *s.cfg.StripProxyState {
		up.RemoveAll(radius.AttrProxyState)
	}

	// 4. Message-Authenticator on the upstream hop. We always originate one
	// when enabled; the legacy MA from the NAS cannot survive re-signing
	// because the HMAC key and covered bytes both changed.
	if *s.cfg.UpstreamRequireMA {
		up = radius.SignMessageAuthenticator(up, upSecret)
	} else {
		up.RemoveAll(radius.AttrMessageAuthenticator)
	}

	var raw []byte
	if p.Code == radius.AccountingRequest {
		// Accounting requests authenticate with MD5 over a zeroed auth field.
		acctAuth := radius.AccountingRequestAuthenticator(up, upSecret)
		up.Authenticator = acctAuth
		raw, err = radius.Encode(up, acctAuth)
	} else {
		raw, err = radius.Encode(up, reqAuth)
	}
	if err != nil {
		return nil, nil, err
	}
	return up, raw, nil
}

// validateAndRewriteResponse performs every upstream-side check before any
// byte is returned to the NAS. Returns the finalized datagram, or nil when
// the response was dropped (a reject is synthesized in that case).
func (s *Server) validateAndRewriteResponse(conn *net.UDPConn, l *leg,
	addr netip.Addr, src *net.UDPAddr, req, upReq, resp *radius.Packet, downSecret []byte) []byte {

	sp := l.client.(secretProvider)
	upSecret := sp.Secret()

	// Weak-but-mandatory MD5 authenticator check. Passing it proves nothing
	// against a collision attack; failing it proves tampering or misconfig.
	if !radius.VerifyResponseAuthenticator(resp, upReq.Authenticator, upSecret) {
		s.metrics.Inc("radguard_policy_drops_total")
		s.log.Error("response authenticator invalid, dropping",
			slog.String("src", addr.String()), slog.Int("upstream_id", int(resp.Identifier)))
		s.sendReject(conn, src, req, downSecret)
		return nil
	}

	// Strong check: Message-Authenticator HMAC.
	maErr := radius.VerifyMessageAuthenticator(resp, upSecret)
	if maErr != nil && !errors.Is(maErr, radius.ErrNoMessageAuthenticator) {
		// Present and wrong: treat as an active attack signature.
		s.metrics.Inc("radguard_ma_failed_total")
		s.metrics.Inc("radguard_policy_drops_total")
		s.log.Error("response Message-Authenticator invalid, dropping",
			slog.String("src", addr.String()))
		s.sendReject(conn, src, req, downSecret)
		return nil
	}
	if errors.Is(maErr, radius.ErrNoMessageAuthenticator) && *s.cfg.UpstreamRequireMA {
		// Missing on a leg where we required MA. Fail closed.
		s.metrics.Inc("radguard_ma_missing_total")
		s.metrics.Inc("radguard_policy_drops_total")
		s.log.Error("upstream response missing required Message-Authenticator",
			slog.String("src", addr.String()))
		s.sendReject(conn, src, req, downSecret)
		return nil
	}
	if maErr == nil {
		s.metrics.Inc("radguard_ma_verified_total")
	}

	// Heuristics on the response: this is where forged-Accept collision
	// artifacts (echoed Proxy-State blobs, duplicated sink attributes) surface.
	findings := detect.Inspect(resp, detect.DirUpstream)
	for _, f := range findings {
		s.reportFinding(addr, f)
	}
	if s.cfg.DropOnCriticalHeuristic && detect.HasCritical(findings) {
		s.metrics.Inc("radguard_policy_drops_total")
		s.log.Error("critical collision heuristic on response, dropping",
			slog.String("src", addr.String()))
		s.sendReject(conn, src, req, downSecret)
		return nil
	}

	return s.rewriteForDownstream(conn, src, req, resp, downSecret)
}

// rewriteForDownstream re-identifies and re-signs a validated response for
// the NAS leg. The NAS matches on its own identifier, never the upstream one.
func (s *Server) rewriteForDownstream(conn *net.UDPConn, src *net.UDPAddr,
	req, resp *radius.Packet, downSecret []byte) []byte {

	out := resp.Clone()
	out.Identifier = req.Identifier

	if *s.cfg.StripProxyState {
		out.RemoveAll(radius.AttrProxyState)
	}
	// The upstream HMAC is meaningless under the downstream secret; replace it
	// whenever we are injecting MA or the response already carried one.
	if s.cfg.InjectMADownstream || out.Has(radius.AttrMessageAuthenticator) {
		out = radius.SignMessageAuthenticator(out, downSecret)
	} else {
		out.RemoveAll(radius.AttrMessageAuthenticator)
	}

	auth := radius.ResponseAuthenticator(out, req.Authenticator, downSecret)
	out.Authenticator = auth
	raw, err := radius.Encode(out, auth)
	if err != nil {
		s.log.Error("encoding downstream response", slog.Any("err", err))
		return nil
	}

	s.metrics.Inc("radguard_auth_responses_total")
	if _, werr := conn.WriteToUDP(raw, src); werr != nil {
		s.log.Warn("writing response to NAS", slog.Any("err", werr))
		return nil
	}
	return raw
}

// sendReject synthesizes an Access-Reject bound to the NAS's request so a
// dropped exchange still terminates cleanly on the client side.
func (s *Server) sendReject(conn *net.UDPConn, src *net.UDPAddr,
	req *radius.Packet, downSecret []byte) {
	s.metrics.Inc("radguard_synth_reject_total")
	reject := &radius.Packet{
		Code:       radius.AccessReject,
		Identifier: req.Identifier,
	}
	reject = radius.SignMessageAuthenticator(reject, downSecret)
	auth := radius.ResponseAuthenticator(reject, req.Authenticator, downSecret)
	raw, err := radius.Encode(reject, auth)
	if err != nil {
		s.log.Error("encoding synthetic reject", slog.Any("err", err))
		return
	}
	if _, err := conn.WriteToUDP(raw, src); err != nil {
		s.log.Warn("writing synthetic reject", slog.Any("err", err))
	}
}

// handleRetransmit replays a completed response or holds an in-flight retry.
func (s *Server) handleRetransmit(conn *net.UDPConn, l *leg,
	addr netip.Addr, src *net.UDPAddr, e *table.Entry) {
	s.metrics.Inc("radguard_retransmits_total")
	if e.Completed && e.Response != nil {
		if _, err := conn.WriteToUDP(e.Response, src); err != nil {
			s.log.Warn("replaying cached response", slog.Any("err", err))
		}
		return
	}
	// In-flight retransmit: the upstream client's own retry loop owns
	// transmission toward the server. Nothing is sent upstream again — a
	// duplicate request could get two divergent answers from the server.
	s.log.Debug("in-flight retransmit acknowledged",
		slog.String("src", addr.String()), slog.Int("retransmits", e.Retransmits))
}
