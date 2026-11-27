package proxy

import (
	"context"
	"errors"
	"net"
	"time"

	"radguard/internal/radius"
)

// UDPClient speaks classic UDP RADIUS to one upstream endpoint.
// The shared secret is held only here and in the policy layer; packets cross
// module boundaries in parsed form plus their raw bytes.
type UDPClient struct {
	addr    *net.UDPAddr
	conn    *net.UDPConn
	timeout time.Duration
	secret  []byte
}

// NewUDPClient dials (lazily binding) the upstream auth or accounting port.
func NewUDPClient(address string, timeout time.Duration, secret []byte) (*UDPClient, error) {
	addr, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return nil, err
	}
	return &UDPClient{addr: addr, conn: conn, timeout: timeout, secret: secret}, nil
}

// Secret exposes the upstream secret for re-signing helpers.
func (c *UDPClient) Secret() []byte { return c.secret }

// Exchange sends raw and waits for a matching response, retransmitting the
// exact datagram with exponential-ish linear backoff (timeout, 2x, 3x...).
// A response whose code or identifier does not match is ignored as a stray.
func (c *UDPClient) Exchange(ctx context.Context, req *radius.Packet, raw []byte, retries int) (*radius.Packet, []byte, error) {
	buf := make([]byte, radius.MaxPacketSize)
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		deadline := time.Now().Add(c.timeout * time.Duration(attempt+1))
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		if err := c.conn.SetReadDeadline(deadline); err != nil {
			return nil, nil, err
		}
		if _, err := c.conn.Write(raw); err != nil {
			lastErr = err
			continue
		}
		for {
			n, err := c.conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					lastErr = err
					break // retry
				}
				if ctx.Err() != nil {
					return nil, nil, ctx.Err()
				}
				lastErr = err
				break
			}
			if n < radius.HeaderSize {
				continue
			}
			if buf[1] != req.Identifier || !responseCodeFor(buf[0], req.Code) {
				continue // not ours; keep waiting within this deadline
			}
			resp, perr := radius.Parse(buf[:n])
			if perr != nil {
				// A malformed response from a legitimate server is itself a
				// security event; surface rather than silently swallow.
				return nil, nil, perr
			}
			return resp, append([]byte(nil), buf[:n]...), nil
		}
	}
	return nil, nil, lastErr
}

// Close releases the socket.
func (c *UDPClient) Close() error { return c.conn.Close() }

// responseCodeFor maps request codes to the response codes we accept.
func responseCodeFor(respCode byte, reqCode radius.Code) bool {
	switch reqCode {
	case radius.AccessRequest:
		return respCode == byte(radius.AccessAccept) ||
			respCode == byte(radius.AccessReject) ||
			respCode == byte(radius.AccessChallenge)
	case radius.AccountingRequest:
		return respCode == byte(radius.AccountingResponse)
	case radius.StatusServer:
		return respCode == byte(radius.StatusClient) || respCode == byte(radius.AccessAccept) ||
			respCode == byte(radius.AccessReject)
	}
	return false
}
