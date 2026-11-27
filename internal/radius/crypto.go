package radius

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/subtle"
	"errors"
)

// ErrNoMessageAuthenticator is returned by VerifyMessageAuthenticator when
// the attribute is missing rather than present-but-wrong. Callers must keep
// the two cases distinct: a missing MA is a legacy-device policy decision,
// whereas a wrong MA on an existing attribute is an attack signature.
var ErrNoMessageAuthenticator = errors.New("radius: packet has no Message-Authenticator")

// responseAuthInput builds MD5(code||id||length||requestAuth||attributes||secret)
// with the response's own header authenticator slot set to the request's
// authenticator. The length field is the serialized response length.
func md5Digest(p *Packet, headerAuth [16]byte, secret []byte) [16]byte {
	// Encode is allocation-light enough for the hot path and guarantees the
	// HMAC and the wire bytes always derive from one canonical serialization.
	b, err := Encode(p, headerAuth)
	if err != nil {
		// All packets that reach here were parsed or built by us, so this is
		// a programmer error, not attacker-controlled input.
		panic(err)
	}
	h := md5.New()
	h.Write(b)
	h.Write(secret)
	var sum [16]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// ResponseAuthenticator computes the authenticator for an Access-Accept,
// Access-Reject, Access-Challenge or Accounting-Response, per RFC 2865 §3
// and RFC 2866 §4.2. requestAuth is the authenticator of the corresponding
// client request as seen on this hop (the proxy regenerates both on forward).
func ResponseAuthenticator(p *Packet, requestAuth [16]byte, secret []byte) [16]byte {
	return md5Digest(p, requestAuth, secret)
}

// VerifyResponseAuthenticator validates a server response.
//
// Important: this check alone does NOT stop Blast-RADIUS. The MD5 it performs
// is the very primitive the chosen-prefix collision attacks — an in-path
// attacker can make a forged Access-Accept match. It is kept (cheap, and
// catches trivial tampering and configuration faults) but every response must
// additionally carry a verifiable Message-Authenticator for real assurance.
func VerifyResponseAuthenticator(p *Packet, requestAuth [16]byte, secret []byte) bool {
	want := ResponseAuthenticator(p, requestAuth, secret)
	return subtle.ConstantTimeCompare(want[:], p.Authenticator[:]) == 1
}

// AccountingRequestAuthenticator computes the authenticator of an
// Accounting-Request (RFC 2866 §4.1): MD5(code||id||length||16 zero octets
// ||attributes||secret).
func AccountingRequestAuthenticator(p *Packet, secret []byte) [16]byte {
	var zero [16]byte
	return md5Digest(p, zero, secret)
}

// VerifyAccountingRequest validates an Accounting-Request's authenticator.
// As with responses, MD5 here is collision-weak; Message-Authenticator is the
// strong check when the NAS can emit one.
func VerifyAccountingRequest(p *Packet, secret []byte) bool {
	want := AccountingRequestAuthenticator(p, secret)
	return subtle.ConstantTimeCompare(want[:], p.Authenticator[:]) == 1
}

// setOrReplaceMA puts a 16-octet placeholder into the attribute list. The
// returned packet is a shallow copy; callers mutate the returned value only.
func setOrReplaceMA(p *Packet) *Packet {
	q := *p
	attrs := make([]Attribute, 0, len(p.Attributes)+1)
	var placeholder [16]byte
	replaced := false
	for _, a := range p.Attributes {
		if a.Type == AttrMessageAuthenticator {
			if replaced {
				continue // collapse duplicates: two MAs can never both verify
			}
			attrs = append(attrs, Attribute{Type: AttrMessageAuthenticator, Value: placeholder[:]})
			replaced = true
			continue
		}
		attrs = append(attrs, a)
	}
	if !replaced {
		// RFC 3579 §3.2: MA may appear anywhere among the attributes;
		// appending keeps every other attribute's wire offset stable.
		attrs = append(attrs, Attribute{Type: AttrMessageAuthenticator, Value: placeholder[:]})
	}
	q.Attributes = attrs
	q.maValueOffset = -1
	return &q
}

// SignMessageAuthenticator returns a copy of p carrying a correct
// Message-Authenticator for this RADIUS hop, computed with secret.
//
// The HMAC input is the entire packet with the header authenticator field
// zeroed and the MA value zeroed (RFC 3579 §3.2; the zero-header-auth
// convention also makes the value independent of the MD5 authenticator).
func SignMessageAuthenticator(p *Packet, secret []byte) *Packet {
	q := setOrReplaceMA(p)
	var zeroAuth [16]byte
	b, err := Encode(q, zeroAuth)
	if err != nil {
		panic(err)
	}
	mac := hmac.New(md5.New, secret)
	mac.Write(b)
	sum := mac.Sum(nil)
	for i := range q.Attributes {
		if q.Attributes[i].Type == AttrMessageAuthenticator {
			q.Attributes[i].Value = sum
			break
		}
	}
	return q
}

// VerifyMessageAuthenticator checks the Message-Authenticator HMAC.
//
// For wire-received packets it compares against the untouched original bytes
// (constant time), so any parser-canonicalization discrepancy between the
// proxy and the peer cannot be laundered through re-encoding. Locally built or
// mutated packets fall back to canonical verification.
func VerifyMessageAuthenticator(p *Packet, secret []byte) error {
	if !p.Has(AttrMessageAuthenticator) {
		return ErrNoMessageAuthenticator
	}
	want, err := canonicalMA(p, secret)
	if err != nil {
		return err
	}

	if p.maValueOffset >= 0 && len(p.Raw) >= p.maValueOffset+16 {
		got := p.Raw[p.maValueOffset : p.maValueOffset+16]
		if hmac.Equal(got, want) {
			return nil
		}
		// Fall through to canonical check: harmless if Raw is authoritative,
		// but covers packets rebuilt before verification.
	}
	got, _ := p.First(AttrMessageAuthenticator)
	if len(got) == 16 && hmac.Equal(got, want) {
		return nil
	}
	return errors.New("radius: Message-Authenticator mismatch")
}

// canonicalMA recomputes the HMAC from a normalized packet: MA value zeroed,
// header authenticator zeroed.
func canonicalMA(p *Packet, secret []byte) ([]byte, error) {
	q := setOrReplaceMA(p) // replace whatever value with the zero placeholder
	var zeroAuth [16]byte
	b, err := Encode(q, zeroAuth)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(md5.New, secret)
	mac.Write(b)
	return mac.Sum(nil), nil
}

// EncryptUserPassword applies RFC 2865 §5.2 with the given request
// authenticator and this hop's shared secret. A proxy must re-encrypt when it
// regenerates the request authenticator or terminates onto a different secret.
func EncryptUserPassword(password, requestAuth [16]byte, secret []byte) []byte {
	const block = 16
	out := make([]byte, len(password))
	var last [16]byte = requestAuth
	for off := 0; off < len(password); off += block {
		h := md5.New()
		h.Write(secret)
		h.Write(last[:])
		keystream := h.Sum(nil)
		for i := 0; i < block; i++ {
			out[off+i] = password[off+i] ^ keystream[i]
		}
		copy(last[:], out[off:off+block])
	}
	return out
}

// DecryptUserPassword reverses EncryptUserPassword. It exists primarily for
// integration tests and policy tooling that needs to inspect PAP credentials;
// the forwarding path does not decrypt.
func DecryptUserPassword(encrypted, requestAuth [16]byte, secret []byte) []byte {
	const block = 16
	out := make([]byte, len(encrypted))
	var last [16]byte = requestAuth
	for off := 0; off < len(encrypted); off += block {
		h := md5.New()
		h.Write(secret)
		h.Write(last[:])
		keystream := h.Sum(nil)
		for i := 0; i < block; i++ {
			out[off+i] = encrypted[off+i] ^ keystream[i]
		}
		copy(last[:], encrypted[off:off+block])
	}
	return out
}

// PadUserPassword zero-pads a cleartext password to a 16-octet multiple
// (RFC 2865 limits the result to 128 octets).
func PadUserPassword(password []byte) ([16]byte, []byte, bool) {
	var auth [16]byte
	if len(password) == 0 || len(password) > 128 {
		return auth, nil, false
	}
	padded := make([]byte, ((len(password)+15)/16)*16)
	copy(padded, password)
	return auth, padded, true
}
