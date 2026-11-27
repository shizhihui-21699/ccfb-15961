package radius

import (
	"crypto/rand"
	"encoding/binary"
)

// NewRequestAuthenticator returns 16 cryptographically random octets for an
// Access-Request authenticator (RFC 2865 §3) generated on this proxy hop.
// crypto/rand is mandatory: a predictable request authenticator would let an
// offline attacker precompute User-Password keystreams.
func NewRequestAuthenticator() ([16]byte, error) {
	var a [16]byte
	if _, err := rand.Read(a[:]); err != nil {
		return a, err
	}
	return a, nil
}

// SetUint32 encodes an unsigned 32-bit RADIUS integer attribute (RFC 2865 §5.2).
func SetUint32(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

// Uint32 decodes a 32-bit RADIUS integer; ok is false on wrong length.
func Uint32(b []byte) (uint32, bool) {
	if len(b) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(b), true
}
