package radius

import (
	"errors"
)

// Parse errors. A malformed datagram must never reach the upstream server or
// be forwarded back to a NAS: the proxy drops and logs every one of these.
var (
	ErrShortPacket    = errors.New("radius: packet shorter than 20-byte header")
	ErrLengthMismatch = errors.New("radius: declared length does not match datagram size")
	ErrLengthTooSmall = errors.New("radius: length field smaller than header")
	ErrAttrTruncated  = errors.New("radius: attribute header truncated")
	ErrAttrLength     = errors.New("radius: attribute length invalid (<2) or runs past packet end")
	ErrPacketTooLarge = errors.New("radius: packet exceeds 4096 octets")
)

// Packet is a parsed RADIUS message.
//
// Raw retains the original datagram bytes so retransmissions can be forwarded
// verbatim and forensic logging can quote exact wire data; it is nil for
// packets constructed locally. After mutating Attributes, Raw is stale and
// must not be used for crypto or forwarding — call Encode instead.
type Packet struct {
	Code          Code
	Identifier    uint8
	Authenticator [16]byte
	Attributes    []Attribute

	Raw []byte

	// maValueOffset is the absolute offset in Raw where the Message-Authenticator
	// value begins; -1 when absent. Set by Parse, used for constant-time checks
	// against the untouched wire bytes.
	maValueOffset int
}

// Parse decodes a RADIUS datagram. It rejects every framing violation instead
// of tolerating trailing garbage, since ambiguous encodings are exactly what
// collision tooling exploits to desynchronize parsers.
func Parse(b []byte) (*Packet, error) {
	if len(b) < HeaderSize {
		return nil, ErrShortPacket
	}
	if len(b) > MaxPacketSize {
		return nil, ErrPacketTooLarge
	}
	declared := int(b[2])<<8 | int(b[3])
	if declared < HeaderSize {
		return nil, ErrLengthTooSmall
	}
	if declared != len(b) {
		return nil, ErrLengthMismatch
	}

	p := &Packet{
		Code:          Code(b[0]),
		Identifier:    b[1],
		maValueOffset: -1,
	}
	copy(p.Authenticator[:], b[4:20])
	p.Raw = append(p.Raw, b...)

	off := HeaderSize
	end := declared
	for off < end {
		if end-off < 2 {
			return nil, ErrAttrTruncated
		}
		at := AttributeType(b[off])
		attrLen := int(b[off+1])
		if attrLen < 2 || off+attrLen > end {
			return nil, ErrAttrLength
		}
		val := make([]byte, attrLen-2)
		copy(val, b[off+2:off+attrLen])
		if at == AttrMessageAuthenticator {
			if attrLen-2 != 16 {
				return nil, ErrAttrLength
			}
			if p.maValueOffset != -1 {
				// Duplicate MA: ambiguous which HMAC a verifier would check.
				return nil, errors.New("radius: duplicate Message-Authenticator attribute")
			}
			p.maValueOffset = off + 2
		}
		p.Attributes = append(p.Attributes, Attribute{Type: at, Value: val})
		off += attrLen
	}

	return p, nil
}

// Encode serializes the packet with the supplied authenticator field.
// Attribute order is the order of Attributes, which Parse preserves exactly,
// so Parse followed by Encode reproduces the original wire bytes.
func Encode(p *Packet, authenticator [16]byte) ([]byte, error) {
	total := HeaderSize
	for _, a := range p.Attributes {
		total += 2 + len(a.Value)
	}
	if total > MaxPacketSize {
		return nil, ErrPacketTooLarge
	}

	b := make([]byte, total)
	b[0] = byte(p.Code)
	b[1] = p.Identifier
	b[2] = byte(total >> 8)
	b[3] = byte(total)
	copy(b[4:20], authenticator[:])

	off := HeaderSize
	for _, a := range p.Attributes {
		b[off] = byte(a.Type)
		b[off+1] = byte(2 + len(a.Value))
		copy(b[off+2:], a.Value)
		off += 2 + len(a.Value)
	}
	return b, nil
}

// First returns the value of the first attribute of the given type and
// whether it exists.
func (p *Packet) First(t AttributeType) ([]byte, bool) {
	for i := range p.Attributes {
		if p.Attributes[i].Type == t {
			return p.Attributes[i].Value, true
		}
	}
	return nil, false
}

// All returns every attribute of the given type, in wire order.
func (p *Packet) All(t AttributeType) [][]byte {
	var out [][]byte
	for i := range p.Attributes {
		if p.Attributes[i].Type == t {
			out = append(out, p.Attributes[i].Value)
		}
	}
	return out
}

// Count returns how many attributes of the given type are present.
func (p *Packet) Count(t AttributeType) int {
	n := 0
	for i := range p.Attributes {
		if p.Attributes[i].Type == t {
			n++
		}
	}
	return n
}

// Has reports whether the packet contains the attribute type.
func (p *Packet) Has(t AttributeType) bool {
	for i := range p.Attributes {
		if p.Attributes[i].Type == t {
			return true
		}
	}
	return false
}

// Add appends an attribute.
func (p *Packet) Add(t AttributeType, value []byte) {
	v := make([]byte, len(value))
	copy(v, value)
	p.Attributes = append(p.Attributes, Attribute{Type: t, Value: v})
}

// RemoveAll deletes every attribute of the given type and returns how many
// were removed.
func (p *Packet) RemoveAll(t AttributeType) int {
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

// Clone returns a deep copy safe to mutate independently. The clone's Raw is
// retained untouched for reference but flagged stale by having no MA offset.
func (p *Packet) Clone() *Packet {
	q := &Packet{
		Code:          p.Code,
		Identifier:    p.Identifier,
		Authenticator: p.Authenticator,
		Attributes:    make([]Attribute, len(p.Attributes)),
		maValueOffset: -1,
	}
	if p.Raw != nil {
		q.Raw = append(q.Raw, p.Raw...)
	}
	for i, a := range p.Attributes {
		val := make([]byte, len(a.Value))
		copy(val, a.Value)
		q.Attributes[i] = Attribute{Type: a.Type, Value: val}
	}
	return q
}
