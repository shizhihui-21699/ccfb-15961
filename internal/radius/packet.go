// Package radius implements the small subset of RADIUS needed by radius-guard.
//
// It intentionally has no third-party dependencies. The cryptographic checks
// follow RFC 2865/2866/2869: Response/Accounting authenticators are MD5
// constructions, while Message-Authenticator is HMAC-MD5.
package radius

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	CodeAccessRequest      uint8 = 1
	CodeAccessAccept       uint8 = 2
	CodeAccessReject       uint8 = 3
	CodeAccountingRequest  uint8 = 4
	CodeAccountingResponse uint8 = 5
	CodeAccessChallenge    uint8 = 11
	CodeStatusServer       uint8 = 12
	CodeStatusClient       uint8 = 13
	CodeDisconnectRequest  uint8 = 40
	CodeDisconnectACK      uint8 = 41
	CodeDisconnectNAK      uint8 = 42
	CodeCoARequest         uint8 = 43
	CodeCoAACK             uint8 = 44
	CodeCoANAK             uint8 = 45

	AttrUserName             uint8 = 1
	AttrUserPassword         uint8 = 2
	AttrCHAPPassword         uint8 = 3
	AttrProxyState           uint8 = 33
	AttrAcctStatusType       uint8 = 40
	AttrEAPMessage           uint8 = 79
	AttrMessageAuthenticator uint8 = 80

	AuthenticatorSize = 16
	HeaderSize        = 20
	MaxAttributeValue = 253
	MaxPacketSize     = 4096
)

var (
	ErrShortPacket       = errors.New("radius: packet is shorter than 20 bytes")
	ErrBadLength         = errors.New("radius: invalid packet length")
	ErrPacketTooLarge    = errors.New("radius: packet exceeds RFC 2865 4096 byte limit")
	ErrShortAttribute    = errors.New("radius: attribute length is less than 2")
	ErrAttributeOverflow = errors.New("radius: attribute extends past packet length")
	ErrAttributeValue    = errors.New("radius: attribute value longer than 253 bytes")
	ErrTrailingBytes     = errors.New("radius: bytes after declared packet length")
	ErrBadMA             = errors.New("radius: malformed Message-Authenticator")
)

// Attr is one raw RADIUS attribute. Raw values are retained so unknown
// attributes are forwarded without interpretation.
type Attr struct {
	Type  uint8
	Value []byte
}

// Packet is a decoded RADIUS packet.
type Packet struct {
	Code          uint8
	ID            uint8
	Authenticator [AuthenticatorSize]byte
	Attributes    []Attr
}

// Decode parses one complete RADIUS datagram/frame. It rejects trailing bytes;
// callers reading a stream must frame using ReadStreamPacket first.
func Decode(b []byte) (*Packet, error) {
	if len(b) < HeaderSize {
		return nil, ErrShortPacket
	}
	length := int(binary.BigEndian.Uint16(b[2:4]))
	if length < HeaderSize {
		return nil, fmt.Errorf("%w: %d", ErrBadLength, length)
	}
	if length > MaxPacketSize {
		return nil, fmt.Errorf("%w: %d", ErrPacketTooLarge, length)
	}
	if length > len(b) {
		return nil, fmt.Errorf("%w: declared %d, got %d", ErrBadLength, length, len(b))
	}
	if len(b) > length {
		return nil, fmt.Errorf("%w: %d extra byte(s)", ErrTrailingBytes, len(b)-length)
	}

	p := &Packet{Code: b[0], ID: b[1]}
	copy(p.Authenticator[:], b[4:20])

	for off := HeaderSize; off < length; {
		if length-off < 2 {
			return nil, ErrShortAttribute
		}
		attrLen := int(b[off+1])
		if attrLen < 2 {
			return nil, fmt.Errorf("%w: type %d has length %d", ErrShortAttribute, b[off], attrLen)
		}
		if off+attrLen > length {
			return nil, fmt.Errorf("%w: type %d length %d at offset %d", ErrAttributeOverflow, b[off], attrLen, off)
		}
		a := Attr{Type: b[off], Value: append([]byte(nil), b[off+2:off+attrLen]...)}
		p.Attributes = append(p.Attributes, a)
		off += attrLen
	}
	return p, nil
}

// Marshal encodes the packet and fills the Length field.
func (p *Packet) Marshal() ([]byte, error) {
	if p == nil {
		return nil, errors.New("radius: nil packet")
	}
	length := HeaderSize
	for _, a := range p.Attributes {
		if len(a.Value) > MaxAttributeValue {
			return nil, fmt.Errorf("%w: type %d has %d bytes", ErrAttributeValue, a.Type, len(a.Value))
		}
		length += 2 + len(a.Value)
	}
	if length > MaxPacketSize {
		return nil, fmt.Errorf("%w: %d", ErrPacketTooLarge, length)
	}

	b := make([]byte, length)
	b[0] = p.Code
	b[1] = p.ID
	binary.BigEndian.PutUint16(b[2:4], uint16(length))
	copy(b[4:20], p.Authenticator[:])

	off := HeaderSize
	for _, a := range p.Attributes {
		b[off] = a.Type
		b[off+1] = uint8(2 + len(a.Value))
		copy(b[off+2:], a.Value)
		off += 2 + len(a.Value)
	}
	return b, nil
}

func (p *Packet) Clone() *Packet {
	if p == nil {
		return nil
	}
	c := &Packet{Code: p.Code, ID: p.ID, Authenticator: p.Authenticator}
	c.Attributes = make([]Attr, len(p.Attributes))
	for i, a := range p.Attributes {
		c.Attributes[i] = Attr{Type: a.Type, Value: append([]byte(nil), a.Value...)}
	}
	return c
}

func (p *Packet) Get(t uint8) [][]byte {
	var out [][]byte
	for _, a := range p.Attributes {
		if a.Type == t {
			out = append(out, append([]byte(nil), a.Value...))
		}
	}
	return out
}

func (p *Packet) First(t uint8) ([]byte, bool) {
	for _, a := range p.Attributes {
		if a.Type == t {
			return append([]byte(nil), a.Value...), true
		}
	}
	return nil, false
}

func (p *Packet) Has(t uint8) bool {
	for _, a := range p.Attributes {
		if a.Type == t {
			return true
		}
	}
	return false
}

func (p *Packet) Count(t uint8) int {
	n := 0
	for _, a := range p.Attributes {
		if a.Type == t {
			n++
		}
	}
	return n
}

// RemoveAll deletes every attribute of type t.
func (p *Packet) RemoveAll(t uint8) int {
	kept := p.Attributes[:0]
	removed := 0
	for _, a := range p.Attributes {
		if a.Type == t {
			removed++
			continue
		}
		kept = append(kept, a)
	}
	p.Attributes = kept
	return removed
}

// messageAuthenticatorInput returns an encoded packet with the unique
// Message-Authenticator value replaced by 16 zero bytes, as required by
// RFC 2869.
func messageAuthenticatorInput(p *Packet) ([]byte, error) {
	matches := 0
	idx := -1
	for i := range p.Attributes {
		if p.Attributes[i].Type == AttrMessageAuthenticator {
			matches++
			idx = i
		}
	}
	if matches != 1 {
		return nil, fmt.Errorf("%w: found %d attributes", ErrBadMA, matches)
	}
	if len(p.Attributes[idx].Value) != AuthenticatorSize {
		return nil, fmt.Errorf("%w: length %d", ErrBadMA, len(p.Attributes[idx].Value))
	}

	c := p.Clone()
	for i := range c.Attributes {
		if c.Attributes[i].Type == AttrMessageAuthenticator {
			var zero [AuthenticatorSize]byte
			c.Attributes[i].Value = zero[:]
		}
	}
	return c.Marshal()
}

// CalculateMessageAuthenticator computes HMAC-MD5 with the MA field zeroed.
func CalculateMessageAuthenticator(p *Packet, secret []byte) ([AuthenticatorSize]byte, error) {
	input, err := messageAuthenticatorInput(p)
	if err != nil {
		return [AuthenticatorSize]byte{}, err
	}
	mac := hmac.New(md5.New, secret)
	_, _ = mac.Write(input)
	var sum [md5.Size]byte
	copy(sum[:], mac.Sum(nil))
	return sum, nil
}

// VerifyMessageAuthenticator requires exactly one well-formed MA and uses
// constant-time comparison. The packet's Authenticator field must already be
// the authenticator value covered by HMAC: Request Authenticator for
// Access-Request, or the matching request authenticator for responses.
func VerifyMessageAuthenticator(p *Packet, secret []byte) bool {
	values := p.Get(AttrMessageAuthenticator)
	if len(values) != 1 || len(values[0]) != AuthenticatorSize {
		return false
	}
	want, err := CalculateMessageAuthenticator(p, secret)
	if err != nil {
		return false
	}
	return hmac.Equal(values[0], want[:])
}

// VerifyResponseMessageAuthenticator verifies a response MA using the matching
// request authenticator in the HMAC input, as RFC 2869 requires.
func VerifyResponseMessageAuthenticator(response *Packet, requestAuthenticator [AuthenticatorSize]byte, secret []byte) bool {
	c := response.Clone()
	c.Authenticator = requestAuthenticator
	return VerifyMessageAuthenticator(c, secret)
}

// SignMessageAuthenticator removes existing MA attributes, adds a zero-valued
// placeholder in the standards-preferred position, calculates HMAC-MD5, and
// inserts the result. Access response codes place MA first.
func SignMessageAuthenticator(p *Packet, secret []byte) error {
	_, wasFirst := firstAttributeMA(p)
	p.RemoveAll(AttrMessageAuthenticator)
	placeholder := Attr{Type: AttrMessageAuthenticator, Value: make([]byte, AuthenticatorSize)}

	firstPreferred := isAccessResponse(p.Code) || wasFirst
	if firstPreferred {
		p.Attributes = append([]Attr{placeholder}, p.Attributes...)
	} else {
		p.Attributes = append(p.Attributes, placeholder)
	}

	sum, err := CalculateMessageAuthenticator(p, secret)
	if err != nil {
		return err
	}
	for i := range p.Attributes {
		if p.Attributes[i].Type == AttrMessageAuthenticator {
			p.Attributes[i].Value = sum[:]
			return nil
		}
	}
	return ErrBadMA
}

func firstAttributeMA(p *Packet) (index int, ok bool) {
	for i, a := range p.Attributes {
		if a.Type == AttrMessageAuthenticator {
			return i, i == 0
		}
	}
	return -1, false
}

func isAccessResponse(code uint8) bool {
	return code == CodeAccessAccept || code == CodeAccessReject || code == CodeAccessChallenge
}

// CalculateResponseAuthenticator implements RFC 2865's Response Authenticator.
// The encoded response is temporarily treated as if its authenticator were the
// matching request authenticator.
func CalculateResponseAuthenticator(response *Packet, requestAuthenticator [AuthenticatorSize]byte, secret []byte) ([AuthenticatorSize]byte, error) {
	raw, err := response.Marshal()
	if err != nil {
		return [AuthenticatorSize]byte{}, err
	}
	copy(raw[4:20], requestAuthenticator[:])
	h := md5.New()
	_, _ = h.Write(raw)
	_, _ = h.Write(secret)
	var out [AuthenticatorSize]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func VerifyResponseAuthenticator(response *Packet, requestAuthenticator [AuthenticatorSize]byte, secret []byte) bool {
	want, err := CalculateResponseAuthenticator(response, requestAuthenticator, secret)
	if err != nil {
		return false
	}
	return hmac.Equal(response.Authenticator[:], want[:])
}

// CalculateRequestMD5Authenticator implements the authenticator construction
// used by Accounting-Request (RFC 2866), CoA-Request and
// Disconnect-Request (RFC 5176): MD5(packet with zero authenticator + secret).
func CalculateRequestMD5Authenticator(p *Packet, secret []byte) ([AuthenticatorSize]byte, error) {
	raw, err := p.Marshal()
	if err != nil {
		return [AuthenticatorSize]byte{}, err
	}
	var zero [AuthenticatorSize]byte
	copy(raw[4:20], zero[:])
	h := md5.New()
	_, _ = h.Write(raw)
	_, _ = h.Write(secret)
	var out [AuthenticatorSize]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func VerifyRequestMD5Authenticator(p *Packet, secret []byte) bool {
	want, err := CalculateRequestMD5Authenticator(p, secret)
	if err != nil {
		return false
	}
	return hmac.Equal(p.Authenticator[:], want[:])
}

// IsMD5AuthenticatorRequest reports request codes whose authenticator is an
// MD5 over a zero authenticator rather than a random nonce.
func IsMD5AuthenticatorRequest(code uint8) bool {
	switch code {
	case CodeAccountingRequest, CodeDisconnectRequest, CodeCoARequest:
		return true
	default:
		return false
	}
}

// IsAccessPacket reports codes in the BlastRADIUS mitigation scope.
func IsAccessPacket(code uint8) bool {
	switch code {
	case CodeAccessRequest, CodeAccessAccept, CodeAccessReject, CodeAccessChallenge:
		return true
	default:
		return false
	}
}
