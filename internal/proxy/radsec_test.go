package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"

	"radiusguard/internal/policy"
	"radiusguard/internal/radius"
)

type upstreamFunc struct {
	scope string
	fn    func([]byte) error
}

func (u upstreamFunc) Scope() string         { return u.scope }
func (u upstreamFunc) Send(raw []byte) error { return u.fn(raw) }

func testCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestRadSecTLSListenerFramedExchange(t *testing.T) {
	serverTLS := &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}, MinVersion: tls.VersionTLS12}
	p := New(Config{
		Policies:       testPolicyStore(t, policy.StageTLS),
		UpstreamSecret: []byte(testUpstreamSecret),
	})
	p.SetUpstream(upstreamFunc{scope: "fake-radsec", fn: func(raw []byte) error {
		req, err := radius.Decode(raw)
		if err != nil {
			return err
		}
		if !radius.VerifyMessageAuthenticator(req, []byte(testUpstreamSecret)) {
			t.Error("fake RadSec upstream got invalid MA")
		}
		respRaw := signedTestResponse(t, req, []byte(testUpstreamSecret), radius.CodeAccessAccept)
		go p.HandleUpstreamPacket(respRaw, "fake-radsec")
		return nil
	}})

	srv, err := ListenTLS("127.0.0.1:0", serverTLS, p)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	conn, err := tls.Dial("tcp", srv.listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, // test certificate is self-signed
		MinVersion:         tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	var ra [16]byte
	ra[15] = 42
	req := &radius.Packet{Code: radius.CodeAccessRequest, ID: 8, Authenticator: ra}
	if _, err := radius.WritePacket(conn, req); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, _, err := radius.ReadStreamPacket(conn)
	if err != nil {
		t.Fatal(err)
	}
	if resp.ID != 8 || resp.Code != radius.CodeAccessAccept {
		t.Fatalf("unexpected response code/id: %d/%d", resp.Code, resp.ID)
	}
	if !radius.VerifyResponseAuthenticator(resp, ra, []byte(testClientSecret)) {
		t.Fatal("TLS client response authenticator failed")
	}
}
