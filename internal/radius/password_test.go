package radius

import (
	"bytes"
	"testing"
)

func TestUserPasswordEncryptDecryptAndReencrypt(t *testing.T) {
	oldSecret := []byte("nas-to-proxy-secret")
	newSecret := []byte("proxy-to-server-secret")
	var ra [16]byte
	for i := range ra {
		ra[i] = byte(i + 0x10)
	}
	password := []byte("correct horse battery staple")

	encrypted, err := EncryptUserPassword(password, oldSecret, ra)
	if err != nil {
		t.Fatal(err)
	}
	if len(encrypted)%16 != 0 || bytes.Contains(encrypted, password) {
		t.Fatalf("bad ciphertext length=%d or plaintext leaked", len(encrypted))
	}
	decrypted, err := DecryptUserPassword(encrypted, oldSecret, ra)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, password) {
		t.Fatalf("decrypted %q != %q", decrypted, password)
	}

	p := &Packet{Code: CodeAccessRequest, Authenticator: ra, Attributes: []Attr{
		{Type: AttrUserName, Value: []byte("alice")},
		{Type: AttrUserPassword, Value: encrypted},
	}}
	if err := ReencryptUserPasswords(p, oldSecret, newSecret); err != nil {
		t.Fatal(err)
	}
	got, err := DecryptUserPassword(p.Attributes[1].Value, newSecret, ra)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, password) {
		t.Fatalf("re-encrypted password decrypt = %q", got)
	}
	if _, err := DecryptUserPassword(p.Attributes[1].Value, oldSecret, ra); err == nil {
		// Wrong secret should not return the original padded plaintext. It may
		// return garbage without an error, so compare instead of requiring err.
		oldGot, _ := DecryptUserPassword(p.Attributes[1].Value, oldSecret, ra)
		if bytes.Equal(oldGot, password) {
			t.Fatal("password still decryptable with old secret after re-encryption")
		}
	}
}
