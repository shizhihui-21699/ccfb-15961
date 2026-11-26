// Package proxy contains the enforcement pipeline and transport-independent
// RADIUS transaction handling.
package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"radiusguard/internal/detect"
	"radiusguard/internal/metrics"
	"radiusguard/internal/policy"
	"radiusguard/internal/radius"
	"radiusguard/internal/session"
)

// Upstream is the server-facing transport.
type Upstream interface {
	Scope() string
	Send(raw []byte) error
}

// Config configures a Proxy.
type Config struct {
	Policies          *policy.Store
	UpstreamSecret    []byte
	UpstreamTransport string // "udp" or "tls"

	// AllowProxyStateMismatch puts Proxy-State echo enforcement in audit mode.
	// The safe default is to drop a response with unechoed/inserted state.
	AllowProxyStateMismatch bool

	Session session.Config
	Logger  *slog.Logger
	Metrics *metrics.Registry
}

type Proxy struct {
	cfg      Config
	table    *session.Table
	upstream Upstream
	log      *slog.Logger
	metrics  *metrics.Registry
}

func New(cfg Config) *Proxy {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	if cfg.Metrics == nil {
		cfg.Metrics = metrics.New()
	}
	if cfg.Policies == nil {
		cfg.Policies, _ = policy.NewStore()
	}
	return &Proxy{
		cfg:     cfg,
		table:   session.NewTable(cfg.Session),
		log:     cfg.Logger,
		metrics: cfg.Metrics,
	}
}

func (p *Proxy) SetUpstream(u Upstream)     { p.upstream = u }
func (p *Proxy) Table() *session.Table      { return p.table }
func (p *Proxy) Metrics() *metrics.Registry { return p.metrics }

// northCarrier retains the policy snapshot and response writer for the life of
// one transaction. A policy reload therefore cannot make a matching response
// impossible to translate.
type northCarrier struct {
	client *policy.Client
	write  func([]byte) error
}

func (c *northCarrier) send(raw []byte) error {
	if c == nil || c.write == nil {
		return errors.New("proxy: no downstream response writer")
	}
	return c.write(raw)
}

// HandleRequest processes one downstream datagram/frame. remote is host:port;
// transport is "udp", "tcp", or "tls". write sends a packet back on the
// correct UDP socket or stream.
func (p *Proxy) HandleRequest(raw []byte, remote, transport string, write func([]byte) error) {
	start := time.Now()
	p.metrics.Inc("datagram.in")

	client, ip, known := p.cfg.Policies.LookupAddr(remote)
	if !known {
		p.metrics.Inc("client.unknown.drop")
		p.log.Warn("dropping RADIUS from unknown client", "remote", remote)
		return
	}
	clientName := client.Name
	p.metrics.Inc("client." + clientName + ".in")

	pkt, err := radius.Decode(raw)
	if err != nil {
		p.metrics.Inc("packet.decode_error")
		p.log.Warn("dropping malformed RADIUS packet", "client", clientName, "remote", remote, "err", err)
		return
	}

	// Accounting and RFC 5176 request codes use the zero-authenticator MD5
	// construction. They take a compatibility-first path so billing and CoA/DM
	// are not blocked by the Access-Request MA rollout.
	if radius.IsMD5AuthenticatorRequest(pkt.Code) {
		p.handleMD5Request(pkt, raw, client, ip.String(), remote, transport, write, start)
		return
	}

	if client.RequireTLS() && transport != "tls" {
		p.metrics.Inc("policy.tls_required.drop")
		p.log.Warn("dropping packet: device requires RadSec/TLS", "client", clientName, "remote", remote, "transport", transport)
		return
	}

	findings := detect.InspectRequest(pkt, client.TrustedProxy, client.ProxyStateByteThreshold())
	maPresent := pkt.Has(radius.AttrMessageAuthenticator)
	maValid := maPresent && radius.VerifyMessageAuthenticator(pkt, client.Secret)
	if maPresent && !maValid {
		findings = append(findings, detect.InvalidAuthenticator("message", map[string]any{"direction": "request"}))
	}
	p.recordFindings(findings, clientName, pkt.ID, remote)

	proxyStates := pkt.Get(radius.AttrProxyState)
	riskyProxyState := len(proxyStates) > 0 && !maValid
	if riskyProxyState && client.LimitProxyState && !client.TrustedProxy && client.ProxyState == policy.ProxyStateReject {
		p.metrics.Inc("proxy_state.limit.drop")
		p.log.Warn("dropping legacy packet carrying unauthenticated Proxy-State", "client", clientName, "radius_id", pkt.ID)
		return
	}

	if pkt.Code == radius.CodeAccessRequest && client.RequireRequestMA(transport) && !maValid {
		p.metrics.Inc("policy.message_authenticator.drop")
		p.log.Warn("dropping packet: valid Message-Authenticator required",
			"client", clientName, "radius_id", pkt.ID, "present", maPresent, "transport", transport)
		return
	}
	if maPresent && !maValid && client.EnforcementOn() {
		p.metrics.Inc("policy.message_authenticator_invalid.drop")
		p.log.Warn("dropping packet: present but invalid Message-Authenticator",
			"client", clientName, "radius_id", pkt.ID, "transport", transport)
		return
	}

	stripProxyState := !client.TrustedProxy && client.ProxyState == policy.ProxyStateStrip
	var sentProxyState [][]byte
	if !stripProxyState {
		sentProxyState = proxyStates
	}

	north := session.NorthKey{Transport: transport, Addr: remote, ID: pkt.ID}
	tx, duplicate, cached, err := p.table.Begin(session.BeginInput{
		North:          north,
		Raw:            raw,
		RequestCode:    pkt.Code,
		RequestAuth:    pkt.Authenticator,
		ClientName:     clientName,
		ClientIP:       ip.String(),
		Carrier:        &northCarrier{client: client, write: write},
		SentProxyState: sentProxyState,
	})
	if err != nil {
		p.log.Error("session begin failed", "err", err)
		return
	}

	if cached != nil {
		p.metrics.Inc("retransmit.cached_response")
		if err := write(cached); err != nil {
			p.metrics.Inc("downstream.write_error")
			p.log.Debug("cached response write failed", "err", err)
		}
		return
	}

	if duplicate {
		p.metrics.Inc("retransmit.in_flight")
		if len(tx.UpstreamRaw) > 0 && p.upstream != nil {
			if err := p.upstream.Send(tx.UpstreamRaw); err != nil {
				p.metrics.Inc("upstream.retransmit_error")
				p.log.Debug("upstream retransmit failed", "err", err)
			}
		}
		return
	}

	if p.upstream == nil {
		p.metrics.Inc("upstream.unavailable")
		p.log.Error("no upstream transport configured")
		return
	}

	upstreamID, err := p.table.ReserveUpstreamID(tx.Seq, p.upstream.Scope())
	if err != nil {
		p.metrics.Inc("upstream.id_exhausted")
		p.log.Error("no upstream RADIUS IDs available", "client", clientName, "err", err)
		return
	}

	up := pkt.Clone()
	up.ID = upstreamID
	if stripProxyState {
		up.RemoveAll(radius.AttrProxyState)
	}

	if up.Code == radius.CodeAccessRequest {
		// Re-encrypt secret-dependent PAP material from the NAS trust domain to
		// the upstream trust domain before calculating the upstream MA.
		if err := radius.ReencryptUserPasswords(up, client.Secret, p.cfg.UpstreamSecret); err != nil {
			p.metrics.Inc("pap.reencrypt_error.drop")
			p.log.Warn("cannot re-encrypt User-Password with configured secrets", "client", client.Name, "err", err)
			return
		}
		// The proxy always places a valid upstream MA. For legacy devices this
		// is the compatibility bridge; for modern devices it is a re-sign with
		// the upstream secret after ID translation.
		up.RemoveAll(radius.AttrMessageAuthenticator)
		if err := radius.SignMessageAuthenticator(up, p.cfg.UpstreamSecret); err != nil {
			p.metrics.Inc("upstream.ma_sign_error")
			p.log.Error("sign upstream MA failed", "err", err)
			return
		}
	}

	upRaw, err := up.Marshal()
	if err != nil {
		p.metrics.Inc("upstream.marshal_error")
		p.log.Error("marshal upstream packet failed", "err", err)
		return
	}
	if err := p.table.StoreUpstreamRequest(tx.Seq, p.upstream.Scope(), upstreamID, upRaw); err != nil {
		p.log.Error("store upstream request failed", "err", err)
		return
	}
	if err := p.upstream.Send(upRaw); err != nil {
		p.metrics.Inc("upstream.send_error")
		p.log.Error("upstream send failed", "err", err)
		return
	}
	p.metrics.Inc("request.forwarded")
	p.metrics.Add("latency.request_prepare_us", time.Since(start).Microseconds())
}

func (p *Proxy) handleMD5Request(raw *radius.Packet, originalRaw []byte, client *policy.Client, clientIP, remote, transport string, write func([]byte) error, start time.Time) {
	isAccounting := raw.Code == radius.CodeAccountingRequest
	kind := "md5_request"
	if isAccounting {
		kind = "accounting"
		p.metrics.Inc("accounting.request")
	} else {
		p.metrics.Inc("md5_request.total")
	}
	if !radius.VerifyRequestMD5Authenticator(raw, client.Secret) {
		// Do not block billing on a secret/rollout mismatch. Record it; the
		// proxy re-signs the upstream leg with its own secret.
		p.metrics.Inc(kind + ".authenticator_invalid_audit")
		p.log.Warn("MD5-authenticator request failed downstream verification; forwarding in compatibility mode",
			"kind", kind, "client", client.Name, "radius_id", raw.ID)
	}

	stripProxyState := !client.TrustedProxy && client.ProxyState == policy.ProxyStateStrip
	var sentProxyState [][]byte
	if !stripProxyState {
		sentProxyState = raw.Get(radius.AttrProxyState)
	}

	north := session.NorthKey{Transport: transport, Addr: remote, ID: raw.ID}
	tx, duplicate, cached, err := p.table.Begin(session.BeginInput{
		North:          north,
		Raw:            originalRaw,
		RequestCode:    raw.Code,
		RequestAuth:    raw.Authenticator,
		ClientName:     client.Name,
		ClientIP:       clientIP,
		Carrier:        &northCarrier{client: client, write: write},
		SentProxyState: sentProxyState,
	})
	if err != nil {
		return
	}
	if cached != nil {
		p.metrics.Inc(kind + ".retransmit.cached_response")
		_ = write(cached)
		return
	}
	if duplicate {
		p.metrics.Inc(kind + ".retransmit.in_flight")
		if len(tx.UpstreamRaw) > 0 && p.upstream != nil {
			_ = p.upstream.Send(tx.UpstreamRaw)
		}
		return
	}
	if p.upstream == nil {
		return
	}

	upstreamID, err := p.table.ReserveUpstreamID(tx.Seq, p.upstream.Scope())
	if err != nil {
		p.metrics.Inc(kind + ".id_exhausted")
		return
	}
	up := raw.Clone()
	up.ID = upstreamID
	if stripProxyState {
		up.RemoveAll(radius.AttrProxyState)
	}
	// Accounting/CoA authenticator covers Code/ID/Length + zero auth + attrs +
	// secret. ID translation therefore requires recomputation.
	sum, err := radius.CalculateRequestMD5Authenticator(up, p.cfg.UpstreamSecret)
	if err != nil {
		p.metrics.Inc(kind + ".sign_error")
		return
	}
	up.Authenticator = sum
	upRaw, err := up.Marshal()
	if err != nil {
		return
	}
	_ = p.table.StoreUpstreamRequest(tx.Seq, p.upstream.Scope(), upstreamID, upRaw)
	if err := p.upstream.Send(upRaw); err != nil {
		p.metrics.Inc(kind + ".send_error")
		return
	}
	p.metrics.Inc(kind + ".forwarded")
	if isAccounting {
		p.metrics.Add("latency.accounting_prepare_us", time.Since(start).Microseconds())
	}
}

// HandleUpstreamPacket verifies and translates a server response. scope must
// match the Upstream.Scope used when the request was sent.
func (p *Proxy) HandleUpstreamPacket(raw []byte, scope string) {
	start := time.Now()
	p.metrics.Inc("upstream.datagram.in")
	resp, err := radius.Decode(raw)
	if err != nil {
		p.metrics.Inc("upstream.decode_error")
		p.log.Warn("dropping malformed upstream packet", "err", err)
		return
	}

	candidates := p.table.LookupUpstream(scope, resp.ID)
	if len(candidates) == 0 {
		p.metrics.Inc("upstream.unsolicited.drop")
		p.log.Warn("dropping unsolicited upstream packet", "radius_id", resp.ID, "code", resp.Code)
		return
	}

	var tx session.Tx
	matched := false
	for _, candidate := range candidates {
		upstreamAuth := candidate.UpstreamRequestAuth
		if upstreamAuth == ([16]byte{}) {
			upstreamAuth = candidate.RequestAuth
		}
		if radius.VerifyResponseAuthenticator(resp, upstreamAuth, p.cfg.UpstreamSecret) {
			tx = candidate
			matched = true
			break
		}
	}
	if !matched {
		p.metrics.Inc("upstream.response_authenticator_invalid.drop")
		p.log.Warn("dropping upstream response: no transaction matches Response Authenticator", "radius_id", resp.ID)
		return
	}
	upstreamAuth := tx.UpstreamRequestAuth
	if upstreamAuth == ([16]byte{}) {
		upstreamAuth = tx.RequestAuth
	}

	carrier, _ := tx.Carrier.(*northCarrier)
	if carrier == nil || carrier.client == nil {
		p.metrics.Inc("downstream.carrier_missing.drop")
		p.log.Error("cannot translate response: downstream carrier unavailable", "tx", tx.Seq)
		return
	}
	client := carrier.client

	findings := detect.InspectResponse(resp)
	findings = append(findings, detect.CompareProxyState(tx.SentProxyState, resp.Get(radius.AttrProxyState))...)

	maPresent := resp.Has(radius.AttrMessageAuthenticator)
	maValid := maPresent && radius.VerifyResponseMessageAuthenticator(resp, upstreamAuth, p.cfg.UpstreamSecret)
	if maPresent && !maValid {
		findings = append(findings, detect.InvalidAuthenticator("message", map[string]any{"direction": "response"}))
	}
	p.recordFindings(findings, client.Name, tx.North.ID, tx.ClientIP)

	sanitizeProxyState := !client.TrustedProxy
	proxyStateSanitized := false
	for _, finding := range findings {
		if finding.Severity != detect.SeverityCritical {
			continue
		}
		isProxyStateFinding := strings.HasPrefix(finding.Rule, "proxy_state.")
		switch {
		case isProxyStateFinding && sanitizeProxyState && client.ProxyState != policy.ProxyStateReject:
			// The response will have every Proxy-State removed before it
			// reaches the NAS, so an inserted/unechoed value cannot reach the
			// vulnerable device. Keep the alert and deliver sanitized packet.
			proxyStateSanitized = true
		case isProxyStateFinding && p.cfg.AllowProxyStateMismatch:
			// Explicit audit-only mode.
		default:
			p.metrics.Inc("security.critical_finding.drop")
			p.log.Error("dropping response due to critical collision/protocol finding",
				"client", client.Name, "rule", finding.Rule, "message", finding.Message)
			return
		}
	}

	if resp.Code == radius.CodeAccessAccept || resp.Code == radius.CodeAccessReject || resp.Code == radius.CodeAccessChallenge {
		upstreamTLS := p.cfg.UpstreamTransport == "tls"
		if maPresent && !maValid {
			p.metrics.Inc("upstream.ma_invalid.drop")
			p.log.Error("dropping response with invalid upstream Message-Authenticator", "client", client.Name)
			return
		}
		if client.RequireUpstreamMA && !upstreamTLS && !maValid {
			p.metrics.Inc("upstream.ma_missing.drop")
			p.log.Error("dropping response: upstream Message-Authenticator required", "client", client.Name, "code", resp.Code)
			return
		}
	}

	down := resp.Clone()
	down.ID = tx.North.ID

	// Proxy-State is hop state. A normal NAS never needs it in a response;
	// removing it here neutralizes collision padding before the legacy device
	// sees the packet. Trusted downstream proxies receive their state back.
	if sanitizeProxyState {
		removed := down.Count(radius.AttrProxyState)
		down.RemoveAll(radius.AttrProxyState)
		if removed > 0 {
			p.metrics.Add("proxy_state.attributes_removed", int64(removed))
		}
		if proxyStateSanitized {
			p.metrics.Inc("proxy_state.insertion_neutralized")
			p.log.Warn("neutralized suspicious Proxy-State by stripping it from downstream response",
				"client", client.Name, "radius_id", tx.North.ID)
		}
	}

	if down.Code == radius.CodeAccessAccept || down.Code == radius.CodeAccessReject || down.Code == radius.CodeAccessChallenge {
		down.RemoveAll(radius.AttrMessageAuthenticator)
		if client.EmitResponseMA {
			// MA HMAC uses the matching request authenticator in the header.
			down.Authenticator = tx.RequestAuth
			if err := radius.SignMessageAuthenticator(down, client.Secret); err != nil {
				p.metrics.Inc("downstream.ma_sign_error")
				p.log.Error("sign downstream MA failed", "err", err)
				return
			}
		}
	}

	responseAuth, err := radius.CalculateResponseAuthenticator(down, tx.RequestAuth, client.Secret)
	if err != nil {
		p.metrics.Inc("downstream.auth_calc_error")
		return
	}
	down.Authenticator = responseAuth
	downRaw, err := down.Marshal()
	if err != nil {
		p.metrics.Inc("downstream.marshal_error")
		return
	}

	if _, err := p.table.Complete(tx.Seq, downRaw); err != nil {
		p.log.Debug("complete transaction failed", "err", err)
	}
	p.metrics.Inc("response.scheduled")
	if tx.RequestCode == radius.CodeAccountingRequest {
		p.metrics.Inc("accounting.response_scheduled")
		p.metrics.Add("latency.accounting_process_us", time.Since(start).Microseconds())
	} else {
		p.metrics.Inc("auth.response_scheduled")
		p.metrics.Add("latency.response_process_us", time.Since(start).Microseconds())
	}

	// Do not let one slow TLS/NAS writer stall the shared upstream read loop.
	// Stream writers are mutex-serialized; UDP writes are safe concurrently.
	clientName := client.Name
	go func() {
		if err := carrier.send(downRaw); err != nil {
			p.metrics.Inc("downstream.send_error")
			p.log.Debug("downstream write failed", "client", clientName, "err", err)
			return
		}
		p.metrics.Inc("response.delivered")
		if tx.RequestCode == radius.CodeAccountingRequest {
			p.metrics.Inc("accounting.response_delivered")
		} else {
			p.metrics.Inc("auth.response_delivered")
		}
	}()
}

func (p *Proxy) recordFindings(findings []detect.Finding, client string, radiusID uint8, remote string) {
	for _, fnd := range findings {
		p.metrics.Inc("finding." + fnd.Rule)
		level := slog.LevelInfo
		switch fnd.Severity {
		case detect.SeverityWarning:
			level = slog.LevelWarn
		case detect.SeverityHigh, detect.SeverityCritical:
			level = slog.LevelError
		}
		p.log.Log(context.Background(), level, "RADIUS security finding",
			"client", client, "remote", remote, "radius_id", radiusID,
			"rule", fnd.Rule, "severity", fnd.Severity, "message", fnd.Message, "details", fnd.Details)
	}
}

// UDPAddrFrom is a small helper for transports.
func UDPAddrFrom(addr net.Addr) *net.UDPAddr {
	if a, ok := addr.(*net.UDPAddr); ok {
		return a
	}
	return nil
}
