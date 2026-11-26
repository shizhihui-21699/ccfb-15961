package radius

import (
	"encoding/binary"
	"fmt"
	"io"
)

// ReadStreamPacket reads one length-framed RADIUS packet from TCP or TLS.
// RADIUS's 2-byte Length field itself provides the stream boundary.
func ReadStreamPacket(r io.Reader) (*Packet, []byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, nil, err
	}
	length := int(binary.BigEndian.Uint16(prefix[2:4]))
	if length < HeaderSize {
		return nil, nil, fmt.Errorf("%w: %d", ErrBadLength, length)
	}
	if length > MaxPacketSize {
		return nil, nil, fmt.Errorf("%w: %d", ErrPacketTooLarge, length)
	}
	raw := make([]byte, length)
	copy(raw[:4], prefix[:])
	if _, err := io.ReadFull(r, raw[4:]); err != nil {
		return nil, nil, err
	}
	p, err := Decode(raw)
	if err != nil {
		return nil, raw, err
	}
	return p, raw, nil
}

// WritePacket marshals and writes a complete length-framed packet.
func WritePacket(w io.Writer, p *Packet) ([]byte, error) {
	raw, err := p.Marshal()
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(raw); err != nil {
		return raw, err
	}
	return raw, nil
}
