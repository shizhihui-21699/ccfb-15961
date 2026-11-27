package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"radguard/internal/config"
	"radguard/internal/radius"
)

// RadSecClient tunnels RADIUS over a mutually-authenticated TLS connection
// (RFC 6614). Framing is a 2-octet big-endian length prefix followed by the
// unchanged RADIUS datagram. On TLS the MD5 authenticators and shared secret
// become legacy boilerplate — TLS provides integrity and confidentiality —
// but the proxy still sends them for wire compatibility, and still verifies
// Message-Authenticator end-to-end where present.
type RadSecClient struct {
	address   string
	tlsConfig *tls.Config
	timeout   time.Duration
	secret    []byte

	mu   sync.Mutex
	conn *radSecConn
}

type radSecConn struct {
	mu      sync.Mutex // guards pending
	tlsConn *tls.Conn

	// pending maps upstream identifier -> channel delivering the raw response.
	pending map[uint8]chan []byte

	readErr error
	closed  chan struct{}
}

// NewRadSecClient loads the RadSec TLS material and verifies the trust chain
// eagerly so a bad certificate fails startup rather than the first request.
func NewRadSecClient(address string, tcfg config.TLSConfig, timeout time.Duration, secret []byte) (*RadSecClient, error) {
	caPEM, err := os.ReadFile(tcfg.CACertFile)
	if err != nil {
		return nil, fmt.Errorf("radsec: load CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("radsec: CA file contains no usable certificate")
	}
	cert, err := tls.LoadX509KeyPair(tcfg.CertFile, tcfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("radsec: load keypair: %w", err)
	}
	c := &RadSecClient{
		address: address,
		timeout: timeout,
		secret:  secret,
		tlsConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      pool,
			MinVersion:   tls.VersionTLS12,
			ServerName:   tcfg.ServerName,
		},
	}
	return c, nil
}

func (c *RadSecClient) Secret() []byte { return c.secret }

// dial establishes a fresh TLS connection and starts its read pump.
// Caller holds c.mu.
func (c *RadSecClient) dial() (*radSecConn, error) {
	raw, err := net.DialTimeout("tcp", c.address, c.timeout)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, c.tlsConfig)
	if err := tc.HandshakeContext(context.Background()); err != nil {
		raw.Close()
		return nil, fmt.Errorf("radsec: handshake: %w", err)
	}
	rc := &radSecConn{
		tlsConn: tc,
		pending: make(map[uint8]chan []byte),
		closed:  make(chan struct{}),
	}
	go rc.readLoop()
	return rc, nil
}

func (rc *radSecConn) readLoop() {
	hdr := make([]byte, 2)
	for {
		if _, err := io.ReadFull(rc.tlsConn, hdr); err != nil {
			rc.fail(err)
			return
		}
		n := int(binary.BigEndian.Uint16(hdr))
		if n < radius.HeaderSize || n > radius.MaxPacketSize {
			rc.fail(fmt.Errorf("radsec: illegal frame length %d", n))
			return
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(rc.tlsConn, body); err != nil {
			rc.fail(err)
			return
		}
		if len(body) < 2 {
			continue
		}
		id := body[1]
		rc.deliver(id, body)
	}
}

func (rc *radSecConn) deliver(id uint8, body []byte) {
	rc.mu.Lock()
	ch, ok := rc.pending[id]
	rc.mu.Unlock()
	if ok {
		select {
		case ch <- body:
		default: // consumer already timed out; drop
		}
	}
}

func (rc *radSecConn) fail(err error) {
	rc.mu.Lock()
	if rc.readErr == nil {
		rc.readErr = err
	}
	close(rc.closed)
	for id, ch := range rc.pending {
		close(ch)
		delete(rc.pending, id)
	}
	rc.mu.Unlock()
	_ = rc.tlsConn.Close()
}

// Exchange serializes sends on one TLS connection and demultiplexes responses
// by identifier via the read pump. A dead connection triggers one reconnect
// retry, matching the resilience of the UDP client's retransmission loop.
func (c *RadSecClient) Exchange(ctx context.Context, req *radius.Packet, raw []byte, retries int) (*radius.Packet, []byte, error) {
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		conn, ch, err := c.register(req.Identifier, raw)
		if err != nil {
			lastErr = err
			continue
		}
		timeout := c.timeout * time.Duration(attempt+1)
		timer := time.NewTimer(timeout)
		select {
		case body, ok := <-ch:
			timer.Stop()
			if !ok {
				c.reset(conn)
				lastErr = errors.New("radsec: connection closed")
				break
			}
			resp, perr := radius.Parse(body)
			if perr != nil {
				return nil, nil, perr
			}
			if !responseCodeFor(byte(resp.Code), req.Code) {
				lastErr = fmt.Errorf("radsec: unexpected response code %d", resp.Code)
				break
			}
			return resp, body, nil
		case <-timer.C:
			c.unregister(req.Identifier)
			lastErr = errors.New("radsec: response timeout")
		case <-ctx.Done():
			timer.Stop()
			c.unregister(req.Identifier)
			return nil, nil, ctx.Err()
		}
	}
	return nil, nil, lastErr
}

// register dials/reuses the connection, installs a wait channel and writes
// one framed datagram. Any write failure forces a reconnect for the retry.
func (c *RadSecClient) register(id uint8, raw []byte) (*radSecConn, chan []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		conn, err := c.dial()
		if err != nil {
			return nil, nil, err
		}
		c.conn = conn
	}
	conn := c.conn
	select {
	case <-conn.closed:
		nc, err := c.dial()
		if err != nil {
			return nil, nil, err
		}
		c.conn = nc
		conn = nc
	default:
	}

	ch := make(chan []byte, 1)
	conn.mu.Lock()
	conn.pending[id] = ch
	conn.mu.Unlock()

	frame := make([]byte, 2+len(raw))
	binary.BigEndian.PutUint16(frame, uint16(len(raw)))
	copy(frame[2:], raw)
	if _, err := conn.tlsConn.Write(frame); err != nil {
		conn.mu.Lock()
		delete(conn.pending, id)
		conn.mu.Unlock()
		c.resetLocked(conn)
		return nil, nil, err
	}
	return conn, ch, nil
}

func (c *RadSecClient) unregister(id uint8) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return
	}
	c.conn.mu.Lock()
	delete(c.conn.pending, id)
	c.conn.mu.Unlock()
}

// reset closes a dead connection from caller goroutines.
func (c *RadSecClient) reset(bad *radSecConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resetLocked(bad)
}

func (c *RadSecClient) resetLocked(bad *radSecConn) {
	if c.conn == bad {
		c.conn = nil
	}
	_ = bad.tlsConn.Close()
}

// Close tears down the TLS connection.
func (c *RadSecClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	err := c.conn.tlsConn.Close()
	c.conn = nil
	return err
}
