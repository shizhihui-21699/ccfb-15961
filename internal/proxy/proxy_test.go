package proxy

import (
	"context"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"radguard/internal/config"
	"radguard/internal/observability"
	"radguard/internal/radius"
)

const (
	upSecret  = "upstream-secret"
	nasSecret = "nas-secret"
	// Loopback source of the in-process NAS; the proxy keys policy by the
	// datagram's source address, so the NASes entry must match it.
	testNASPrefix = "127.0.0.1/32"
)

// fakeUpstream is a minimal UDP RADIUS server. handler builds the response
// packet (already signed with the upstream secret) or returns nil to drop.
type fakeUpstream struct {
	conn     *net.UDPConn
	secret   []byte
	handler  func(req *radius.Packet) *radius.Packet
	received atomic.Int64
}

func startFakeUpstream(t *testing.T, handler func(*radius.Packet) *radius.Packet) *fakeUpstream {
	t.Helper()
	addr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUpstream{conn: conn, secret: []byte(upSecret), handler: handler}
	go f.serve()
	t.Cleanup(func() { conn.Close() })
	return f
}

func (f *fakeUpstream) serve() {
	buf := make([]byte, radius.MaxPacketSize)
	for {
		n, src, err := f.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req, err := radius.Parse(buf[:n])
		if err != nil {
			continue
		}
		f.received.Add(1)
		resp := f.handler(req)
		if resp == nil {
			continue
		}
		resp.Identifier = req.Identifier
		resp = radius.SignMessageAuthenticator(resp, f.secret)
		auth := radius.ResponseAuthenticator(resp, req.Authenticator, f.secret)
		raw, err := radius.Encode(resp, auth)
		if err != nil {
			continue
		}
		_, _ = f.conn.WriteToUDP(raw, src)
	}
}

func testConfig(t *testing.T, up *fakeUpstream, policy config.Policy) *config.Config {
	t.Helper()
	requireMA := true
	stripPS := true
	c := &config.Config{
		ListenAuth: "127.0.0.1:0",
		ListenAcct: "127.0.0.1:0",
		Upstream: config.Upstream{
			Transport:    config.TransportUDP,
			AuthAddress:  up.conn.LocalAddr().String(),
			AcctAddress:  up.conn.LocalAddr().String(),
			SharedSecret: upSecret,
		},
		DefaultPolicy:           policy,
		UpstreamRequireMA:       &requireMA,
		StripProxyState:         &stripPS,
		UpstreamTimeout:         config.Duration(200 * time.Millisecond),
		UpstreamRetries:         1,
		SessionIdleTTL:          config.Duration(5 * time.Second),
		SweepInterval:           config.Duration(30 * time.Second),
		DropOnCriticalHeuristic: true,
		NASes: []config.NASEntry{
			{Prefix: testNASPrefix, SharedSecret: nasSecret, Policy: policy},
		},
	}
	if err := c.Normalize(); err != nil {
		t.Fatalf("normalize test config: %v", err)
	}
	return c
}

// runProxy starts the server on ephemeral ports and returns its two listener
// addresses plus a shutdown func.
func runProxy(t *testing.T, cfg *config.Config) (authAddr, acctAddr *net.UDPAddr, stop func()) {
	return runProxyWithLog(t, cfg, slog.New(slog.NewTextHandler(discardWriter{},
		&slog.HandlerOptions{Level: slog.LevelError})))
}

func runProxyWithLog(t *testing.T, cfg *config.Config, log *slog.Logger) (authAddr, acctAddr *net.UDPAddr, stop func()) {
	t.Helper()
	// Bind ephemeral ports inside the proxy itself — probing a free port and
	// rebinding races with the kernel and produces ICMP port-unreachable.
	cfg.ListenAuth = "127.0.0.1:0"
	cfg.ListenAcct = "127.0.0.1:0"
	srv, err := New(cfg, log, observability.NewMetrics())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Run(ctx); close(done) }()

	authAddr = srv.AuthLocalAddr()
	acctAddr = srv.AcctLocalAddr()
	return authAddr, acctAddr, func() {
		cancel()
		<-done
		_ = srv.auth.client.Close()
		_ = srv.acct.client.Close()
	}
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// nasRoundTrip sends one datagram as a NAS and waits for the proxy's response.
func nasRoundTrip(t *testing.T, to *net.UDPAddr, raw []byte) (*radius.Packet, []byte) {
	t.Helper()
	conn, err := net.DialUDP("udp", nil, to)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(raw); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, radius.MaxPacketSize)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("NAS read: %v", err)
	}
	p, err := radius.Parse(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	return p, buf[:n]
}

func signedAccessRequest(t *testing.T, id uint8, withMA bool, attrs ...radius.Attribute) (*radius.Packet, []byte) {
	t.Helper()
	auth, err := radius.NewRequestAuthenticator()
	if err != nil {
		t.Fatal(err)
	}
	p := &radius.Packet{
		Code: radius.AccessRequest, Identifier: id, Authenticator: auth,
		Attributes: append([]radius.Attribute{
			{Type: radius.AttrUserName, Value: []byte("alice")},
			{Type: radius.AttrNASIdentifier, Value: []byte("lab-switch")},
		}, attrs...),
	}
	if withMA {
		p = radius.SignMessageAuthenticator(p, []byte(nasSecret))
	}
	raw, err := radius.Encode(p, p.Authenticator)
	if err != nil {
		t.Fatal(err)
	}
	return p, raw
}

// TestE2EAcceptRelayed verifies the happy path: signed request reaches the
// upstream (which must see a valid MA under the upstream secret) and an
// Access-Accept comes back verifiable under the NAS secret.
func TestE2EAcceptRelayed(t *testing.T) {
	up := startFakeUpstream(t, func(req *radius.Packet) *radius.Packet {
		// Upstream leg must carry an MA signed with the upstream secret.
		if err := radius.VerifyMessageAuthenticator(req, []byte(upSecret)); err != nil {
			t.Errorf("upstream MA verification: %v", err)
		}
		return &radius.Packet{Code: radius.AccessAccept}
	})
	cfg := testConfig(t, up, config.PolicyStrict)
	authAddr, _, stop := runProxy(t, cfg)
	defer stop()

	_, raw := signedAccessRequest(t, 42, true)
	resp, respRaw := nasRoundTrip(t, authAddr, raw)
	if resp.Code != radius.AccessAccept {
		t.Fatalf("code = %s", resp.Code)
	}
	// Downstream leg must verify under the NAS secret.
	var reqAuth [16]byte
	copy(reqAuth[:], raw[4:20])
	if !radius.VerifyResponseAuthenticator(resp, reqAuth, []byte(nasSecret)) {
		t.Fatal("downstream response authenticator invalid")
	}
	if err := radius.VerifyMessageAuthenticator(mustParseRaw(t, respRaw), []byte(nasSecret)); err != nil {
		t.Fatalf("downstream MA: %v", err)
	}
}

// TestE2EStrictDropsMissingMA: a legacy switch without MA must get a reject
// under strict policy and never reach the upstream.
func TestE2EStrictDropsMissingMA(t *testing.T) {
	up := startFakeUpstream(t, func(*radius.Packet) *radius.Packet {
		t.Error("upstream must not be contacted under strict drop")
		return nil
	})
	cfg := testConfig(t, up, config.PolicyStrict)
	authAddr, _, stop := runProxy(t, cfg)
	defer stop()

	_, raw := signedAccessRequest(t, 1, false)
	resp, _ := nasRoundTrip(t, authAddr, raw)
	if resp.Code != radius.AccessReject {
		t.Fatalf("want synthesized reject, got %s", resp.Code)
	}
}

// TestE2EMonitorForwardsLegacy: same legacy packet under monitor must pass.
func TestE2EMonitorForwardsLegacy(t *testing.T) {
	up := startFakeUpstream(t, func(req *radius.Packet) *radius.Packet {
		return &radius.Packet{Code: radius.AccessAccept}
	})
	cfg := testConfig(t, up, config.PolicyMonitor)
	authAddr, _, stop := runProxy(t, cfg)
	defer stop()

	_, raw := signedAccessRequest(t, 2, false)
	resp, _ := nasRoundTrip(t, authAddr, raw)
	if resp.Code != radius.AccessAccept {
		t.Fatalf("monitor must forward legacy request, got %s", resp.Code)
	}
	if up.received.Load() != 1 {
		t.Fatalf("upstream received %d packets", up.received.Load())
	}
}

// TestE2EForgedAcceptWithProxyStateBlocked: simulate the Blast-RADIUS shape —
// an upstream response carrying a large, duplicated Proxy-State blob. The
// critical heuristic must turn it into a reject even though MD5 validates.
func TestE2EForgedAcceptWithProxyStateBlocked(t *testing.T) {
	up := startFakeUpstream(t, func(req *radius.Packet) *radius.Packet {
		blob := make([]byte, 220)
		return &radius.Packet{
			Code: radius.AccessAccept,
			Attributes: []radius.Attribute{
				{Type: radius.AttrProxyState, Value: blob},
				{Type: radius.AttrProxyState, Value: make([]byte, 32)},
			},
		}
	})
	cfg := testConfig(t, up, config.PolicyMonitor)
	authAddr, _, stop := runProxy(t, cfg)
	defer stop()

	_, raw := signedAccessRequest(t, 3, true)
	resp, _ := nasRoundTrip(t, authAddr, raw)
	if resp.Code != radius.AccessReject {
		t.Fatalf("forged accept should be replaced by reject, got %s", resp.Code)
	}
}

// TestE2ERetransmitReplaysCachedResponse: a second identical datagram must be
// answered from cache and must not produce a second upstream request.
func TestE2ERetransmitReplaysCachedResponse(t *testing.T) {
	up := startFakeUpstream(t, func(*radius.Packet) *radius.Packet {
		return &radius.Packet{Code: radius.AccessAccept}
	})
	cfg := testConfig(t, up, config.PolicyMonitor)
	authAddr, _, stop := runProxy(t, cfg)
	defer stop()

	p, raw := signedAccessRequest(t, 5, true)
	if r, _ := nasRoundTrip(t, authAddr, raw); r.Code != radius.AccessAccept {
		t.Fatalf("first request failed: %s", r.Code)
	}
	// Second send from the same NAS identifier, identical bytes.
	conn, err := net.DialUDP("udp", nil, authAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write(raw)
	buf := make([]byte, radius.MaxPacketSize)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := radius.Parse(buf[:n])
	if resp.Code != radius.AccessAccept || resp.Identifier != p.Identifier {
		t.Fatalf("cached replay wrong: %s id=%d", resp.Code, resp.Identifier)
	}
	if up.received.Load() != 1 {
		t.Fatalf("retransmit caused %d upstream requests, want 1", up.received.Load())
	}
}

// TestE2EUnknownNASDropped: with no NAS entries configured, every source is
// unknown and must be silently dropped before reaching the upstream.
func TestE2EUnknownNASDropped(t *testing.T) {
	up := startFakeUpstream(t, func(*radius.Packet) *radius.Packet {
		t.Error("unknown NAS must not reach upstream")
		return nil
	})
	cfg := testConfig(t, up, config.PolicyMonitor)
	cfg.NASes = nil // loopback source no longer matches anything
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	authAddr, _, stop := runProxy(t, cfg)
	defer stop()

	conn, err := net.DialUDP("udp", nil, authAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
	auth, _ := radius.NewRequestAuthenticator()
	p := &radius.Packet{Code: radius.AccessRequest, Identifier: 9, Authenticator: auth}
	raw, _ := radius.Encode(p, auth)
	_, _ = conn.Write(raw)
	buf := make([]byte, radius.MaxPacketSize)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("unknown NAS unexpectedly got a response")
	}
}

func mustParseRaw(t *testing.T, b []byte) *radius.Packet {
	t.Helper()
	p, err := radius.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
