package radius

import (
	"bytes"
	"testing"
)

func mustParse(t *testing.T, b []byte) *Packet {
	t.Helper()
	p, err := Parse(b)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

func sampleRequest(t *testing.T) (*Packet, []byte) {
	t.Helper()
	auth, err := NewRequestAuthenticator()
	if err != nil {
		t.Fatalf("rand: %v", err)
	}
	p := &Packet{
		Code:          AccessRequest,
		Identifier:    7,
		Authenticator: auth,
		Attributes: []Attribute{
			{Type: AttrUserName, Value: []byte("operator@example.net")},
			{Type: AttrNASIPAddress, Value: []byte{10, 0, 0, 1}},
			{Type: AttrNASIdentifier, Value: []byte("floor3-sw01")},
		},
	}
	raw, err := Encode(p, auth)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return p, raw
}

func TestParseEncodeRoundTrip(t *testing.T) {
	_, raw := sampleRequest(t)
	p := mustParse(t, raw)
	re, err := Encode(p, p.Authenticator)
	if err != nil {
		t.Fatalf("re-encode: %v", err)
	}
	if !bytes.Equal(raw, re) {
		t.Fatalf("round trip changed wire bytes\nwant %x\n got %x", raw, re)
	}
}

func TestParseRejectsFramingViolations(t *testing.T) {
	_, raw := sampleRequest(t)

	cases := map[string][]byte{
		"short":           raw[:10],
		"length mismatch": append(append([]byte{}, raw...), 0),
		"attr truncated":  raw[:len(raw)-1],
		"too large":       make([]byte, MaxPacketSize+1),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(b); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}

	// Declared length smaller than header.
	bad := append([]byte{}, raw...)
	bad[2], bad[3] = 0, 10
	if _, err := Parse(bad); err == nil {
		t.Fatal("expected error for sub-header length")
	}
}

func TestMessageAuthenticatorSignAndVerify(t *testing.T) {
	secret := []byte("downstream-shared-secret")
	p, raw := sampleRequest(t)
	parsed := mustParse(t, raw)
	_ = p

	signed := SignMessageAuthenticator(parsed, secret)
	signedRaw, err := Encode(signed, signed.Authenticator)
	if err != nil {
		t.Fatalf("encode signed: %v", err)
	}
	got := mustParse(t, signedRaw)
	if err := VerifyMessageAuthenticator(got, secret); err != nil {
		t.Fatalf("verify own signature: %v", err)
	}

	// Wrong secret must fail.
	if err := VerifyMessageAuthenticator(got, []byte("attacker-guess")); err == nil {
		t.Fatal("HMAC verified under wrong secret")
	}

	// Flip one payload byte after signing: wire verification must catch it.
	tampered := append([]byte{}, signedRaw...)
	tampered[len(tampered)-1] ^= 0x01
	tp := mustParse(t, tampered)
	if err := VerifyMessageAuthenticator(tp, secret); err == nil {
		t.Fatal("tampered packet passed Message-Authenticator verification")
	}
}

func TestMissingMAReturnsSentinel(t *testing.T) {
	_, raw := sampleRequest(t)
	p := mustParse(t, raw)
	if err := VerifyMessageAuthenticator(p, []byte("s")); err != ErrNoMessageAuthenticator {
		t.Fatalf("want ErrNoMessageAuthenticator, got %v", err)
	}
}

func TestResponseAuthenticatorSelfConsistent(t *testing.T) {
	secret := []byte("upstream-secret")
	req, _ := sampleRequest(t)

	resp := &Packet{
		Code:       AccessAccept,
		Identifier: req.Identifier,
		Attributes: []Attribute{
			{Type: AttrServiceType, Value: SetUint32(2)},
			{Type: AttrFramedIPAddress, Value: []byte{192, 0, 2, 42}},
		},
	}
	auth := ResponseAuthenticator(resp, req.Authenticator, secret)
	resp.Authenticator = auth
	raw, err := Encode(resp, auth)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	parsed := mustParse(t, raw)
	if !VerifyResponseAuthenticator(parsed, req.Authenticator, secret) {
		t.Fatal("response authenticator failed to verify")
	}
	// Tamper with an attribute: the MD5 must mismatch.
	raw2 := append([]byte{}, raw...)
	raw2[len(raw2)-1] ^= 0xFF
	p2 := mustParse(t, raw2)
	if VerifyResponseAuthenticator(p2, req.Authenticator, secret) {
		t.Fatal("tampered response authenticated")
	}
}

func TestAccountingAuthenticatorRoundTrip(t *testing.T) {
	secret := []byte("acct-secret")
	p := &Packet{
		Code:       AccountingRequest,
		Identifier: 3,
		Attributes: []Attribute{
			{Type: AttrAcctStatusType, Value: SetUint32(1)},
			{Type: AttrAcctSessionID, Value: []byte("sess-7788")},
		},
	}
	auth := AccountingRequestAuthenticator(p, secret)
	p.Authenticator = auth
	raw, err := Encode(p, auth)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	parsed := mustParse(t, raw)
	if !VerifyAccountingRequest(parsed, secret) {
		t.Fatal("accounting authenticator failed to verify")
	}
}

func TestUserPasswordReEncryptionAcrossHops(t *testing.T) {
	password := make([]byte, 16)
	for i := range password {
		password[i] = byte('A' + i%26)
	}
	downSecret := []byte("nas-secret")
	upSecret := []byte("server-secret")

	downAuth, _ := NewRequestAuthenticator()
	enc1 := EncryptUserPassword([16]byte(password), downAuth, downSecret)

	// Proxy hop: decrypt with old auth/secret, re-encrypt with new ones.
	clear := DecryptUserPassword([16]byte(enc1), downAuth, downSecret)
	if !bytes.Equal(clear, password) {
		t.Fatalf("decrypt mismatch: %q", clear)
	}
	upAuth, _ := NewRequestAuthenticator()
	enc2 := EncryptUserPassword([16]byte(clear), upAuth, upSecret)
	if bytes.Equal(enc1, enc2) {
		t.Fatal("re-encryption produced identical ciphertext across hops")
	}
	recovered := DecryptUserPassword([16]byte(enc2), upAuth, upSecret)
	if !bytes.Equal(recovered, password) {
		t.Fatalf("upstream decryption mismatch: %q", recovered)
	}
}

func TestDuplicateMARejected(t *testing.T) {
	secret := []byte("s")
	p, _ := sampleRequest(t)
	signed := SignMessageAuthenticator(p, secret)
	// Force a second MA into the raw bytes.
	dup := signed.Clone()
	dup.Add(AttrMessageAuthenticator, make([]byte, 16))
	auth, _ := NewRequestAuthenticator()
	raw, err := Encode(dup, auth)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if _, err := Parse(raw); err == nil {
		t.Fatal("parser accepted duplicate Message-Authenticator")
	}
}
