package proxy

import (
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"radiusguard/internal/radius"
)

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// StreamUpstream is a length-framed RADIUS/TCP or RadSec/TLS upstream.
type StreamUpstream struct {
	conn  net.Conn
	scope string
	write sync.Mutex
}

func NewStreamUpstream(conn net.Conn, scope string) *StreamUpstream {
	if scope == "" {
		scope = fmt.Sprintf("stream:%s->%s", conn.LocalAddr(), conn.RemoteAddr())
	}
	return &StreamUpstream{conn: conn, scope: scope}
}

func DialTLSUpstream(address string, config *tls.Config) (*StreamUpstream, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", address, config)
	if err != nil {
		return nil, err
	}
	return NewStreamUpstream(conn, "radsec-upstream"), nil
}

func DialTCPUpstream(address string) (*StreamUpstream, error) {
	conn, err := net.DialTimeout("tcp", address, 10*time.Second)
	if err != nil {
		return nil, err
	}
	return NewStreamUpstream(conn, "radius-tcp-upstream"), nil
}

func (u *StreamUpstream) Scope() string { return u.scope }

func (u *StreamUpstream) Send(raw []byte) error {
	u.write.Lock()
	defer u.write.Unlock()
	_ = u.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := writeAll(u.conn, raw); err != nil {
		_ = u.conn.Close()
		return err
	}
	return nil
}

func (u *StreamUpstream) Close() error { return u.conn.Close() }

// ServeResponses reads framed packets until the stream closes.
func (u *StreamUpstream) ServeResponses(p *Proxy) {
	for {
		_, raw, err := radius.ReadStreamPacket(u.conn)
		if err != nil {
			return
		}
		p.HandleUpstreamPacket(raw, u.scope)
	}
}

// ReconnectingTLSUpstream keeps a RadSec connection alive across server or
// middlebox restarts. It uses one stable session scope so pending transactions
// remain discoverable after reconnect.
type ReconnectingTLSUpstream struct {
	address string
	tlsCfg  *tls.Config
	scope   string
	logger  *slog.Logger

	mu     sync.Mutex
	cur    *StreamUpstream
	closed bool
}

func NewReconnectingTLSUpstream(address string, tlsCfg *tls.Config, logger *slog.Logger) *ReconnectingTLSUpstream {
	if logger == nil {
		logger = slog.Default()
	}
	return &ReconnectingTLSUpstream{address: address, tlsCfg: tlsCfg, scope: "radsec-upstream", logger: logger}
}

func (u *ReconnectingTLSUpstream) Scope() string { return u.scope }

func (u *ReconnectingTLSUpstream) connectLocked() (*StreamUpstream, error) {
	if u.cur != nil {
		return u.cur, nil
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", u.address, u.tlsCfg)
	if err != nil {
		return nil, err
	}
	u.cur = NewStreamUpstream(conn, u.scope)
	return u.cur, nil
}

func (u *ReconnectingTLSUpstream) Send(raw []byte) error {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return net.ErrClosed
	}
	stream, err := u.connectLocked()
	u.mu.Unlock()
	if err != nil {
		return err
	}
	if err := stream.Send(raw); err != nil {
		// Retry once on a freshly established connection. This covers an idle
		// RadSec/TLS session reset by a firewall.
		u.reset(stream)
		u.mu.Lock()
		if u.closed {
			u.mu.Unlock()
			return net.ErrClosed
		}
		stream, err = u.connectLocked()
		u.mu.Unlock()
		if err != nil {
			return err
		}
		return stream.Send(raw)
	}
	return nil
}

func (u *ReconnectingTLSUpstream) reset(expected *StreamUpstream) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.cur == expected {
		_ = u.cur.Close()
		u.cur = nil
	}
}

func (u *ReconnectingTLSUpstream) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.closed = true
	if u.cur != nil {
		return u.cur.Close()
	}
	return nil
}

// Serve maintains the read loop and reconnects with capped exponential backoff.
func (u *ReconnectingTLSUpstream) Serve(p *Proxy) {
	backoff := 250 * time.Millisecond
	for {
		u.mu.Lock()
		if u.closed {
			u.mu.Unlock()
			return
		}
		stream, err := u.connectLocked()
		u.mu.Unlock()

		if err != nil {
			u.logger.Warn("RadSec upstream dial failed; retrying", "addr", u.address, "err", err, "backoff", backoff)
			if !sleepOrClose(backoff, u) {
				return
			}
			if backoff < 10*time.Second {
				backoff *= 2
				if backoff > 10*time.Second {
					backoff = 10 * time.Second
				}
			}
			continue
		}

		backoff = 250 * time.Millisecond
		stream.ServeResponses(p)
		u.reset(stream)
		u.logger.Warn("RadSec upstream read loop ended; reconnecting", "addr", u.address)
		if !sleepOrClose(backoff, u) {
			return
		}
	}
}

func sleepOrClose(d time.Duration, u *ReconnectingTLSUpstream) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
		u.mu.Lock()
		closed := u.closed
		u.mu.Unlock()
		if closed {
			return false
		}
	}
	return true
}

var _ Upstream = (*ReconnectingTLSUpstream)(nil)

type safeStreamWriter struct {
	conn net.Conn
	mu   sync.Mutex
}

func (w *safeStreamWriter) write(raw []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := writeAll(w.conn, raw); err != nil {
		// A partial/timeout write may have left a truncated length-framed
		// packet in the stream. Close rather than risk frame desynchronization.
		_ = w.conn.Close()
		return err
	}
	return nil
}

// TLSServer accepts RadSec/RADIUS-over-TLS connections.
type TLSServer struct {
	listener  net.Listener
	proxy     *Proxy
	transport string
}

func ListenTLS(address string, tlsConfig *tls.Config, p *Proxy) (*TLSServer, error) {
	ln, err := tls.Listen("tcp", address, tlsConfig)
	if err != nil {
		return nil, err
	}
	s := &TLSServer{listener: ln, proxy: p, transport: "tls"}
	go s.serve()
	return s, nil
}

// ListenTCP is mainly useful for local tests or a trusted management network.
func ListenTCP(address string, p *Proxy) (*TLSServer, error) {
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	s := &TLSServer{listener: ln, proxy: p, transport: "tcp"}
	go s.serve()
	return s, nil
}

func (s *TLSServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.serveConn(conn)
	}
}

func (s *TLSServer) serveConn(conn net.Conn) {
	defer conn.Close()
	writer := &safeStreamWriter{conn: conn}
	remote := conn.RemoteAddr().String()
	for {
		// Bound slow/idle stream readers. Five minutes is well beyond the
		// normal RADIUS retry window and avoids holding goroutines forever.
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Minute))
		_, raw, err := radius.ReadStreamPacket(conn)
		if err != nil {
			return
		}
		rawCopy := raw
		remoteAddr := remote
		// Handle concurrently so a stalled upstream dial cannot stop this
		// aggregated RadSec connection from reading other pipelined requests.
		// Session state and the writer are synchronized internally.
		go s.proxy.HandleRequest(rawCopy, remoteAddr, s.transport, func(out []byte) error {
			return writer.write(out)
		})
	}
}

func (s *TLSServer) Close() error { return s.listener.Close() }
