package radius

import (
	"bytes"
	"testing"
)

func TestMessageAuthenticatorRequestRoundTrip(t *testing.T) {
	secret := []byte("very-long-shared-secret")
	var ra [16]byte
	for i := range ra {
		ra[i] = byte(i + 1)
	}
	p := &Packet{
		Code:          CodeAccessRequest,
		ID:            42,
		Authenticator: ra,
		Attributes: []Attr{
			{Type: AttrUserName, Value: []byte("alice")},
			{Type: AttrProxyState, Value: []byte("opaque")},
		},
	}
	if err := SignMessageAuthenticator(p, secret); err != nil {
		t.Fatal(err)
	}
	if got := p.Count(AttrMessageAuthenticator); got != 1 {
		t.Fatalf("MA count = %d, want 1", got)
	}
	if !VerifyMessageAuthenticator(p, secret) {
		t.Fatal("signed request MA did not verify")
	}
	if VerifyMessageAuthenticator(p, []byte("wrong-secret")) {
		t.Fatal("MA verified with wrong secret")
	}

	raw, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyMessageAuthenticator(decoded, secret) {
		t.Fatal("decoded request MA did not verify")
	}
}

func TestResponseAndMessageAuthenticatorsUseRequestAuthenticator(t *testing.T) {
	clientSecret := []byte("client-secret")
	upstreamSecret := []byte("upstream-secret")
	var requestAuth [16]byte
	for i := range requestAuth {
		requestAuth[i] = byte(0xA0 + i)
	}

	// Server side.
	resp := &Packet{Code: CodeAccessAccept, ID: 99, Attributes: []Attr{{Type: 18, Value: []byte("welcome")}}}
	resp.Authenticator = requestAuth // HMAC input uses matching Request Authenticator.
	if err := SignMessageAuthenticator(resp, upstreamSecret); err != nil {
		t.Fatal(err)
	}
	if resp.Attributes[0].Type != AttrMessageAuthenticator {
		t.Fatalf("MA should be first response attribute, got type %d", resp.Attributes[0].Type)
	}
	responseAuth, err := CalculateResponseAuthenticator(resp, requestAuth, upstreamSecret)
	if err != nil {
		t.Fatal(err)
	}
	resp.Authenticator = responseAuth

	raw, err := resp.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyResponseAuthenticator(decoded, requestAuth, upstreamSecret) {
		t.Fatal("Response Authenticator failed")
	}
	if !VerifyResponseMessageAuthenticator(decoded, requestAuth, upstreamSecret) {
		t.Fatal("response MA failed")
	}
	if VerifyResponseMessageAuthenticator(decoded, requestAuth, clientSecret) {
		t.Fatal("response MA unexpectedly verified with client secret")
	}
}

func TestDecodeRejectsTrailingBytesAndBadAttribute(t *testing.T) {
	p := &Packet{Code: CodeAccessReject, ID: 1}
	raw, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(append(append([]byte(nil), raw...), 0xff)); err == nil {
		t.Fatal("expected trailing byte error")
	}

	bad := append([]byte(nil), raw...)
	bad = append(bad, AttrUserName, 200, 'x') // length exceeds packet
	badLen := len(bad)
	bad[2] = byte(badLen >> 8)
	bad[3] = byte(badLen)
	if _, err := Decode(bad); err == nil {
		t.Fatal("expected attribute overflow error")
	}
}

func TestAccountingAuthenticatorRoundTrip(t *testing.T) {
	secret := []byte("acct-secret")
	p := &Packet{Code: CodeAccountingRequest, ID: 5, Attributes: []Attr{{Type: AttrAcctStatusType, Value: []byte{1}}}}
	sum, err := CalculateRequestMD5Authenticator(p, secret)
	if err != nil {
		t.Fatal(err)
	}
	p.Authenticator = sum
	if !VerifyRequestMD5Authenticator(p, secret) {
		t.Fatal("accounting authenticator did not verify")
	}
	if !IsMD5AuthenticatorRequest(CodeAccountingRequest) {
		t.Fatal("accounting request not classified as MD5-authenticator request")
	}
	if !IsMD5AuthenticatorRequest(CodeCoARequest) || !IsMD5AuthenticatorRequest(CodeDisconnectRequest) {
		t.Fatal("RFC 5176 CoA/Disconnect-Request not classified correctly")
	}
	if IsMD5AuthenticatorRequest(CodeDisconnectNAK) {
		t.Fatal("Disconnect-NAK is a response and must not use request MD5 path")
	}
	if bytes.Equal(sum[:], make([]byte, 16)) {
		t.Fatal("authenticator unexpectedly zero")
	}
}
