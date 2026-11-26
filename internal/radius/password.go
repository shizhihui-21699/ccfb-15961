package radius

import (
	"bytes"
	"crypto/md5"
	"errors"
	"fmt"
)

var ErrUserPasswordLength = errors.New("radius: invalid User-Password value length")

// EncryptUserPassword implements RFC 2865 User-Password hiding. The password
// is NUL-padded to a 16-octet boundary and XORed with a chained MD5 stream.
func EncryptUserPassword(password, secret []byte, requestAuthenticator [AuthenticatorSize]byte) ([]byte, error) {
	blocks := (len(password) + 15) / 16
	if blocks == 0 {
		blocks = 1
	}
	if blocks*16 > MaxAttributeValue {
		return nil, fmt.Errorf("%w: encrypted password is %d bytes", ErrUserPasswordLength, blocks*16)
	}
	padded := make([]byte, blocks*16)
	copy(padded, password)
	return cryptUserPassword(padded, secret, requestAuthenticator), nil
}

// DecryptUserPassword reverses RFC 2865 hiding and removes NUL padding.
func DecryptUserPassword(value, secret []byte, requestAuthenticator [AuthenticatorSize]byte) ([]byte, error) {
	padded, err := decryptUserPasswordPadded(value, secret, requestAuthenticator)
	if err != nil {
		return nil, err
	}
	return bytes.TrimRight(padded, "\x00"), nil
}

func decryptUserPasswordPadded(value, secret []byte, requestAuthenticator [AuthenticatorSize]byte) ([]byte, error) {
	if len(value) == 0 || len(value)%16 != 0 || len(value) > MaxAttributeValue {
		return nil, fmt.Errorf("%w: %d bytes", ErrUserPasswordLength, len(value))
	}
	out := make([]byte, len(value))
	prev := requestAuthenticator[:]
	for off := 0; off < len(value); off += 16 {
		h := md5.New()
		_, _ = h.Write(secret)
		_, _ = h.Write(prev)
		sum := h.Sum(nil)

		block := value[off : off+16]
		for i := 0; i < 16; i++ {
			out[off+i] = block[i] ^ sum[i]
		}
		// Chaining uses ciphertext, not plaintext.
		prev = block
	}
	return out, nil
}

func cryptUserPassword(padded, secret []byte, requestAuthenticator [AuthenticatorSize]byte) []byte {
	out := make([]byte, len(padded))
	prev := requestAuthenticator[:]
	for off := 0; off < len(padded); off += 16 {
		h := md5.New()
		_, _ = h.Write(secret)
		_, _ = h.Write(prev)
		sum := h.Sum(nil)

		for i := 0; i < 16; i++ {
			out[off+i] = padded[off+i] ^ sum[i]
		}
		prev = out[off : off+16]
	}
	return out
}

// ReencryptUserPasswords transforms PAP User-Password attributes from the
// downstream NAS secret to the upstream server secret. A RADIUS proxy with
// different secrets on its two legs cannot simply forward these attributes.
// The Request Authenticator is preserved for Access-Request, so the same
// chaining nonce works on both legs.
func ReencryptUserPasswords(p *Packet, oldSecret, newSecret []byte) error {
	if p == nil || bytes.Equal(oldSecret, newSecret) {
		return nil
	}
	for i := range p.Attributes {
		a := &p.Attributes[i]
		if a.Type != AttrUserPassword {
			continue
		}
		padded, err := decryptUserPasswordPadded(a.Value, oldSecret, p.Authenticator)
		if err != nil {
			return err
		}
		a.Value = cryptUserPassword(padded, newSecret, p.Authenticator)
	}
	return nil
}
