package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"

	"radguard/internal/config"
	"radguard/internal/detect"
	"radguard/internal/radius"
)

// maVerdict classifies the downstream Message-Authenticator state.
type maVerdict int

const (
	maOK      maVerdict = iota // present and HMAC valid
	maMissing                  // attribute absent (legacy device)
	maInvalid                  // present but HMAC wrong — attack signature
)

// handleAuth runs the full Access-Request pipeline.
func (s *Server) handleAuth(ctx context.Context, conn *net.UDPConn, l *leg,
	addr netip.Addr, src *net.UDPAddr, p *radius.Packet, raw []byte) {

	secret, ok := s.cfg.NASFor(addr)
	if !ok {
		s.metrics.Inc("radguard_unknown_nas_dropped_total")
		s.log.Warn("unknown NAS, dropping", slog.String("src", addr.String()),
			slog.Int("identifier", int(p.Identifier)))
		return
	}
	downSecret := []byte(secret)
	policy := s.cfg.PolicyFor(addr)

	// Collision heuristics on the inbound request: an in-path attacker can
	// tamper with requests too, not only responses.
	for _, f := range detect.Inspect(p, detect.DirDownstream) {
		s.reportFinding(addr, f)
	}

	verdict := s.checkDownstreamMA(p, downSecret)
	if verdict == maInvalid {
		// An invalid HMAC is never a legacy-compatibility issue. Drop under
		// every policy and synthesize a reject so the NAS fails closed
		// instead of retransmitting into a black hole.
		s.metrics.Inc("radguard_ma_failed_total")
		s.metrics.Inc("radguard_policy_drops_total")
		s.log.Error("invalid Message-Authenticator, dropping",
			slog.String("src", addr.String()), slog.Int("identifier", int(p.Identifier)))
		s.sendReject(conn, src, p, downSecret)
		return
	}

	if verdict == maMissing {
		s.metrics.Inc("radguard_ma_missing_total")
		if s.enforceMissingMA(policy, p) {
			s.metrics.Inc("radguard_policy_drops_total")
			s.log.Warn("policy drop: missing Message-Authenticator",
				slog.String("src", addr.String()),
				slog.String("policy", string(policy)),
				slog.Int("identifier", int(p.Identifier)))
			s.sendReject(conn, src, p, downSecret)
			return
		}
		s.log.Info("missing Message-Authenticator allowed by policy",
			slog.String("src", addr.String()), slog.String("policy", string(policy)),
			slog.Int("identifier", int(p.Identifier)))
	} else {
		s.metrics.Inc("radguard_ma_verified_total")
	}

	// Session handling: exact retransmission vs. ambiguous identifier reuse.
	entry, isRetransmit, err := l.sessions.LookupOrCreate(addr, p.Identifier, raw)
	if err != nil {
		s.metrics.Inc("radguard_id_reuse_dropped_total")
		s.log.Warn("identifier reuse under live session, dropping",
			slog.String("src", addr.String()), slog.Int("identifier", int(p.Identifier)))
		return
	}
	if isRetransmit {
		s.handleRetransmit(conn, l, addr, src, entry)
		return
	}

	upID, err := l.allocator.Alloc()
	if err != nil {
		s.log.Error("upstream identifier exhaustion", slog.Any("err", err))
		s.sendReject(conn, src, p, downSecret)
		return
	}
	l.sessions.SetUpstreamID(addr, p.Identifier, upID)
	l.sessions.SetSecret(addr, p.Identifier, downSecret)

	// Build the upstream hop: fresh authenticator, re-encrypted PAP password,
	// re-signed MA. The original request authenticator never crosses the proxy.
	upstream, upRaw, err := s.buildUpstreamRequest(p, upID, l, downSecret)
	if err != nil {
		l.allocator.Free(upID)
		l.sessions.Delete(addr, p.Identifier)
		s.log.Error("building upstream request failed", slog.Any("err", err))
		s.sendReject(conn, src, p, downSecret)
		return
	}

	resp, _, err := l.client.Exchange(ctx, upstream, upRaw, s.cfg.UpstreamRetries)
	if err != nil {
		s.metrics.Inc("radguard_upstream_timeouts_total")
		l.allocator.Free(upID)
		l.sessions.Delete(addr, p.Identifier)
		s.log.Warn("upstream exchange failed", slog.Any("err", err),
			slog.String("src", addr.String()))
		return
	}

	out := s.validateAndRewriteResponse(conn, l, addr, src, p, upstream, resp, downSecret)
	if out != nil {
		l.sessions.Complete(addr, p.Identifier, out)
	}
}

// checkDownstreamMA verifies the HMAC when present. Missing is recorded but
// not fatal here — the policy layer decides.
func (s *Server) checkDownstreamMA(p *radius.Packet, secret []byte) maVerdict {
	if !p.Has(radius.AttrMessageAuthenticator) {
		return maMissing
	}
	if err := radius.VerifyMessageAuthenticator(p, secret); err != nil {
		if errors.Is(err, radius.ErrNoMessageAuthenticator) {
			return maMissing
		}
		return maInvalid
	}
	return maOK
}

// enforceMissingMA centralizes the three-stage rollout policy.
func (s *Server) enforceMissingMA(policy config.Policy, p *radius.Packet) bool {
	switch policy {
	case config.PolicyStrict:
		return true
	case config.PolicyRelaxed:
		// EAP without MA is a standards violation (RFC 3579) — always enforce.
		return p.Has(radius.AttrEAPMessage)
	default: // monitor
		return false
	}
}
