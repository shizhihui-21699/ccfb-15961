package radius

import "testing"

func BenchmarkSignVerifyMessageAuthenticator(b *testing.B) {
	secret := []byte("benchmark-shared-secret")
	var ra [16]byte
	p := &Packet{
		Code:          CodeAccessRequest,
		ID:            1,
		Authenticator: ra,
		Attributes: []Attr{
			{Type: AttrUserName, Value: []byte("benchmark-user")},
			{Type: AttrEAPMessage, Value: make([]byte, 253)},
		},
	}
	if err := SignMessageAuthenticator(p, secret); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !VerifyMessageAuthenticator(p, secret) {
			b.Fatal("verification failed")
		}
	}
}
