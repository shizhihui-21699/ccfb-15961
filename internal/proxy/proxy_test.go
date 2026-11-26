package proxy

import (
	"bytes"
	"net"
	"testing"
	"time"

	"radiusguard/internal/metrics"
	"radiusguard/internal/policy"
	"radiusguard/internal/radius"
	"radiusguard/internal/session"
)

const (
	testClientSecret   = "client-shared-secret"
	testUpstreamSecret = "upstream-shared-secret"
)

func testPolicyStore(t *testing.T, stage policy.Stage) *policy.Store {
	t.Helper()
	store, err := policy.NewStore(policy.TestClient("local", "127.0.0.1/32", testClientSecret, stage))
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func startFakeUDPUpstream(t *testing.T, secret []byte, respond func(req *radius.Packet, addr *net.UDPAddr) []byte) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req, err := radius.Decode(buf[:n])
			if err != nil {
				t.Errorf("fake upstream decode: %v", err)
				continue
			}
			if req.Code == radius.CodeAccessRequest && !radius.VerifyMessageAuthenticator(req, secret) {
				t.Errorf("fake upstream received access request without valid MA")
			}
			if req.Code == radius.CodeAccountingRequest && !radius.VerifyRequestMD5Authenticator(req, secret) {
				t.Errorf("fake upstream received accounting request with invalid authenticator")
			}
			if enc, ok := req.First(radius.AttrUserPassword); ok {
				pw, err := radius.DecryptUserPassword(enc, secret, req.Authenticator)
				if err != nil {
					t.Errorf("fake upstream PAP decrypt: %v", err)
				} else if string(pw) != "pap-secret" {
					t.Errorf("fake upstream PAP password = %q, want pap-secret", pw)
				}
			}
			resp := respond(req, addr)
			if resp == nil {
				continue
			}
			if _, err := conn.WriteToUDP(resp, addr); err != nil {
				return
			}
		}
	}()
	return conn
}

func signedTestResponse(t *testing.T, req *radius.Packet, secret []byte, code uint8, extraAttrs ...radius.Attr) []byte {
	t.Helper()
	resp := &radius.Packet{Code: code, ID: req.ID, Attributes: extraAttrs}
	resp.Authenticator = req.Authenticator
	if err := radius.SignMessageAuthenticator(resp, secret); err != nil {
		t.Fatal(err)
	}
	responseAuth, err := radius.CalculateResponseAuthenticator(resp, req.Authenticator, secret)
	if err != nil {
		t.Fatal(err)
	}
	resp.Authenticator = responseAuth
	raw, err := resp.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestUDPEndToEndLegacyRequestIsProtectedAndRetransmitCached(t *testing.T) {
	upstreamConn := startFakeUDPUpstream(t, []byte(testUpstreamSecret), func(req *radius.Packet, _ *net.UDPAddr) []byte {
		return signedTestResponse(t, req, []byte(testUpstreamSecret), radius.CodeAccessAccept,
			radius.Attr{Type: 18, Value: []byte("ok")})
	})

	p := New(Config{Policies: testPolicyStore(t, policy.StageAudit), UpstreamSecret: []byte(testUpstreamSecret)})
	up, err := DialUDPUpstream(upstreamConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	p.SetUpstream(up)
	go up.ServeResponses(p)

	server, err := ListenUDP("127.0.0.1:0", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })

	client, err := net.Dial("udp", server.conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })

	var ra [16]byte
	for i := range ra {
		ra[i] = byte(i * 7)
	}
	req := &radius.Packet{
		Code:          radius.CodeAccessRequest,
		ID:            17,
		Authenticator: ra,
		Attributes:    []radius.Attr{{Type: radius.AttrUserName, Value: []byte("bob")}},
	}
	reqRaw, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := client.Write(reqRaw); err != nil {
		t.Fatal(err)
	}
	respRaw1 := readUDP(t, client)
	resp1, err := radius.Decode(respRaw1)
	if err != nil {
		t.Fatal(err)
	}
	if resp1.ID != 17 {
		t.Fatalf("downstream ID = %d, want 17", resp1.ID)
	}
	if resp1.Code != radius.CodeAccessAccept {
		t.Fatalf("code = %d", resp1.Code)
	}
	if !radius.VerifyResponseAuthenticator(resp1, ra, []byte(testClientSecret)) {
		t.Fatal("client-side Response Authenticator verification failed")
	}
	if !radius.VerifyResponseMessageAuthenticator(resp1, ra, []byte(testClientSecret)) {
		t.Fatal("client-side response MA verification failed")
	}

	// Exact retransmission gets the cached translated response.
	if _, err := client.Write(reqRaw); err != nil {
		t.Fatal(err)
	}
	respRaw2 := readUDP(t, client)
	if !bytes.Equal(respRaw1, respRaw2) {
		t.Fatal("cached retransmission response differs from first response")
	}
}

func TestUDPEndToEndPAPSecretReencryption(t *testing.T) {
	upstreamConn := startFakeUDPUpstream(t, []byte(testUpstreamSecret), func(req *radius.Packet, _ *net.UDPAddr) []byte {
		return signedTestResponse(t, req, []byte(testUpstreamSecret), radius.CodeAccessAccept)
	})
	p := New(Config{Policies: testPolicyStore(t, policy.StageAudit), UpstreamSecret: []byte(testUpstreamSecret)})
	up, err := DialUDPUpstream(upstreamConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	p.SetUpstream(up)
	go up.ServeResponses(p)
	server, err := ListenUDP("127.0.0.1:0", p)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	client, err := net.Dial("udp", server.conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var ra [16]byte
	ra[0] = 33
	encPW, err := radius.EncryptUserPassword([]byte("pap-secret"), []byte(testClientSecret), ra)
	if err != nil {
		t.Fatal(err)
	}
	req := &radius.Packet{Code: radius.CodeAccessRequest, ID: 11, Authenticator: ra, Attributes: []radius.Attr{
		{Type: radius.AttrUserName, Value: []byte("carol")},
		{Type: radius.AttrUserPassword, Value: encPW},
	}}
	raw, _ := req.Marshal()
	if _, err := client.Write(raw); err != nil {
		t.Fatal(err)
	}
	respRaw := readUDP(t, client)
	resp, err := radius.Decode(respRaw)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code != radius.CodeAccessAccept {
		t.Fatalf("PAP response code = %d", resp.Code)
	}
}

func TestUDPEndToEndAccountingCompatibility(t *testing.T) {
	upstreamConn := startFakeUDPUpstream(t, []byte(testUpstreamSecret), func(req *radius.Packet, _ *net.UDPAddr) []byte {
		resp := &radius.Packet{Code: radius.CodeAccountingResponse, ID: req.ID}
		if state, ok := req.First(radius.AttrProxyState); ok {
			resp.Attributes = append(resp.Attributes, radius.Attr{Type: radius.AttrProxyState, Value: state})
		}
		auth, err := radius.CalculateResponseAuthenticator(resp, req.Authenticator, []byte(testUpstreamSecret))
		if err != nil {
			t.Fatal(err)
		}
		resp.Authenticator = auth
		raw, err := resp.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	})

	p := New(Config{Policies: testPolicyStore(t, policy.StageAudit), UpstreamSecret: []byte(testUpstreamSecret)})
	up, err := DialUDPUpstream(upstreamConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	p.SetUpstream(up)
	go up.ServeResponses(p)
	server, err := ListenUDP("127.0.0.1:0", p)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	client, err := net.Dial("udp", server.conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	req := &radius.Packet{Code: radius.CodeAccountingRequest, ID: 21, Attributes: []radius.Attr{
		{Type: radius.AttrAcctStatusType, Value: []byte{7}},
		{Type: radius.AttrProxyState, Value: []byte("accounting-hop-state")},
	}}
	acctAuth, err := radius.CalculateRequestMD5Authenticator(req, []byte(testClientSecret))
	if err != nil {
		t.Fatal(err)
	}
	req.Authenticator = acctAuth
	raw, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(raw); err != nil {
		t.Fatal(err)
	}
	respRaw := readUDP(t, client)
	resp, err := radius.Decode(respRaw)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code != radius.CodeAccountingResponse || resp.ID != 21 {
		t.Fatalf("bad accounting response code/id: %d/%d", resp.Code, resp.ID)
	}
	if n := resp.Count(radius.AttrProxyState); n != 0 {
		t.Fatalf("accounting response still contains %d Proxy-State attrs toward NAS", n)
	}
	// The original accounting request authenticator is retained by the proxy
	// transaction and used to re-sign the response toward the NAS.
	if !radius.VerifyResponseAuthenticator(resp, acctAuth, []byte(testClientSecret)) {
		t.Fatal("accounting response authenticator verification failed")
	}
}

func readUDP(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return append([]byte(nil), buf[:n]...)
}

func TestRequireMADropsLegacyPacketWithoutUpstream(t *testing.T) {
	store, err := policy.NewStore(policy.TestClient("strict", "127.0.0.9/32", testClientSecret, policy.StageRequireMA))
	if err != nil {
		t.Fatal(err)
	}
	p := New(Config{Policies: store, UpstreamSecret: []byte(testUpstreamSecret)})
	pkt := &radius.Packet{Code: radius.CodeAccessRequest, ID: 1}
	raw, _ := pkt.Marshal()

	called := make(chan struct{}, 1)
	p.HandleRequest(raw, "127.0.0.9:4000", "udp", func([]byte) error {
		called <- struct{}{}
		return nil
	})
	select {
	case <-called:
		t.Fatal("response writer called for packet that should be dropped")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestForgedAcceptWithValidResponseAuthButNoMAIsDropped(t *testing.T) {
	clientPolicy := policy.TestClient("strict-upstream", "127.0.0.1/32", testClientSecret, policy.StageAudit)
	clientPolicy.RequireUpstreamMA = true
	store, _ := policy.NewStore(clientPolicy)
	reg := metrics.New()
	p := New(Config{Policies: store, UpstreamSecret: []byte(testUpstreamSecret), Metrics: reg})

	var ra [16]byte
	ra[0] = 7
	delivered := make(chan []byte, 1)
	tx, _, _, err := p.Table().Begin(session.BeginInput{
		North:       session.NorthKey{Transport: "udp", Addr: "127.0.0.1:5002", ID: 4},
		Raw:         []byte("forgery-test"),
		RequestCode: radius.CodeAccessRequest,
		RequestAuth: ra,
		Carrier: &northCarrier{client: clientPolicy, write: func(b []byte) error {
			delivered <- b
			return nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := p.Table().ReserveUpstreamID(tx.Seq, "forgery-scope")
	if err != nil {
		t.Fatal(err)
	}

	// The attacker's MD5 collision gives this packet a valid Response
	// Authenticator, but cannot produce the HMAC-MD5 Message-Authenticator.
	forged := &radius.Packet{Code: radius.CodeAccessAccept, ID: id}
	responseAuth, err := radius.CalculateResponseAuthenticator(forged, ra, []byte(testUpstreamSecret))
	if err != nil {
		t.Fatal(err)
	}
	forged.Authenticator = responseAuth
	raw, err := forged.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	p.HandleUpstreamPacket(raw, "forgery-scope")
	select {
	case out := <-delivered:
		t.Fatalf("forged MA-less Accept was delivered: %x", out)
	default:
	}
	if got := reg.Snapshot()["upstream.ma_missing.drop"]; got != 1 {
		t.Fatalf("ma_missing.drop counter = %d, want 1", got)
	}
}

func TestUpstreamResponseWithInsertedProxyStateIsDropped(t *testing.T) {
	clientPolicy := policy.TestClient("local", "127.0.0.1/32", testClientSecret, policy.StageAudit)
	clientPolicy.ProxyState = policy.ProxyStateReject
	store, _ := policy.NewStore(clientPolicy)
	p := New(Config{Policies: store, UpstreamSecret: []byte(testUpstreamSecret)})

	var ra [16]byte
	ra[0] = 9
	tx, _, _, err := p.Table().Begin(session.BeginInput{
		North:          session.NorthKey{Transport: "udp", Addr: "127.0.0.1:5001", ID: 3},
		Raw:            []byte("insertion-test"),
		RequestCode:    radius.CodeAccessRequest,
		RequestAuth:    ra,
		SentProxyState: [][]byte{[]byte("sent-state")},
		Carrier: &northCarrier{
			client: clientPolicy,
			write: func([]byte) error {
				t.Error("inserted Proxy-State response was delivered")
				return nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := p.Table().ReserveUpstreamID(tx.Seq, "test-scope")
	if err != nil {
		t.Fatal(err)
	}

	upstreamReq := &radius.Packet{Code: radius.CodeAccessRequest, ID: id, Authenticator: ra}
	raw := signedTestResponse(t, upstreamReq, []byte(testUpstreamSecret), radius.CodeAccessReject,
		radius.Attr{Type: radius.AttrProxyState, Value: []byte("sent-state")},
		radius.Attr{Type: radius.AttrProxyState, Value: []byte("inserted-collision-block")},
	)
	p.HandleUpstreamPacket(raw, "test-scope")

	// Give a mistakenly asynchronous write no chance to slip through.
	time.Sleep(50 * time.Millisecond)
	if _, ok := p.Table().Get(tx.Seq); !ok {
		t.Fatal("transaction disappeared")
	}
}

func TestStripPolicySanitizesInsertedProxyStateAndDelivers(t *testing.T) {
	clientPolicy := policy.TestClient("strip", "127.0.0.1/32", testClientSecret, policy.StageAudit)
	clientPolicy.ProxyState = policy.ProxyStateStrip
	store, _ := policy.NewStore(clientPolicy)
	p := New(Config{Policies: store, UpstreamSecret: []byte(testUpstreamSecret)})

	var ra [16]byte
	ra[0] = 11
	delivered := make(chan []byte, 1)
	tx, _, _, err := p.Table().Begin(session.BeginInput{
		North:          session.NorthKey{Transport: "udp", Addr: "127.0.0.1:5003", ID: 5},
		Raw:            []byte("strip-test"),
		RequestCode:    radius.CodeAccessRequest,
		RequestAuth:    ra,
		SentProxyState: nil, // strip mode sends none upstream
		Carrier: &northCarrier{client: clientPolicy, write: func(b []byte) error {
			delivered <- b
			return nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := p.Table().ReserveUpstreamID(tx.Seq, "strip-scope")
	if err != nil {
		t.Fatal(err)
	}
	upstreamReq := &radius.Packet{Code: radius.CodeAccessRequest, ID: id, Authenticator: ra}
	raw := signedTestResponse(t, upstreamReq, []byte(testUpstreamSecret), radius.CodeAccessAccept,
		radius.Attr{Type: radius.AttrProxyState, Value: []byte("upstream-or-inserted-state")},
	)
	p.HandleUpstreamPacket(raw, "strip-scope")

	select {
	case out := <-delivered:
		resp, err := radius.Decode(out)
		if err != nil {
			t.Fatal(err)
		}
		if n := resp.Count(radius.AttrProxyState); n != 0 {
			t.Fatalf("delivered response still has %d Proxy-State attrs", n)
		}
		if !radius.VerifyResponseAuthenticator(resp, ra, []byte(testClientSecret)) {
			t.Fatal("sanitized response was not correctly re-signed")
		}
	case <-time.After(time.Second):
		t.Fatal("strip policy dropped a response that should have been sanitized")
	}
}
