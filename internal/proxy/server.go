package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"radguard/internal/config"
	"radguard/internal/observability"
	"radguard/internal/radius"
	"radguard/internal/table"
)

// secretProvider is implemented by both upstream transports; the forwarding
// engine needs the hop secret regardless of wire type.
type secretProvider interface {
	Secret() []byte
}

// leg bundles the per-port state that must stay independent between the auth
// (1812) and accounting (1813) sockets: identifier space, session table and
// upstream client.
type leg struct {
	name      string
	client    Client
	allocator *table.IDAllocator
	sessions  *table.Table
}

// Server is the RADIUS security proxy. One instance owns both UDP listeners.
type Server struct {
	cfg     *config.Config
	log     *slog.Logger
	metrics *observability.Metrics

	auth *leg
	acct *leg

	authConn *net.UDPConn
	acctConn *net.UDPConn

	wg sync.WaitGroup

	// ready is closed once both UDP sockets are bound, so callers reading the
	// local addresses never observe nil conns.
	ready chan struct{}
}

// New constructs a server from validated configuration.
func New(cfg *config.Config, log *slog.Logger, metrics *observability.Metrics) (*Server, error) {
	upSecret := []byte(cfg.Upstream.SharedSecret)
	timeout := cfg.UpstreamTimeout.Std()

	authClient, err := buildClient(cfg, cfg.Upstream.AuthAddress, timeout, upSecret)
	if err != nil {
		return nil, fmt.Errorf("upstream auth: %w", err)
	}
	acctAddr := cfg.Upstream.AcctAddress
	if acctAddr == "" {
		acctAddr = cfg.Upstream.AuthAddress // single-server deployments share the host
	}
	acctClient, err := buildClient(cfg, acctAddr, timeout, upSecret)
	if err != nil {
		_ = authClient.Close()
		return nil, fmt.Errorf("upstream acct: %w", err)
	}

	authAlloc, acctAlloc := newAllocators()
	idle := cfg.SessionIdleTTL.Std()

	s := &Server{
		cfg:     cfg,
		log:     log,
		metrics: metrics,
		ready:   make(chan struct{}),
		auth: &leg{
			name:      "auth",
			client:    authClient,
			allocator: authAlloc,
			sessions:  table.New(idle),
		},
		acct: &leg{
			name:      "acct",
			client:    acctClient,
			allocator: acctAlloc,
			sessions:  table.New(idle),
		},
	}
	return s, nil
}

func buildClient(cfg *config.Config, address string, timeout time.Duration, secret []byte) (Client, error) {
	switch cfg.Upstream.Transport {
	case config.TransportRadSec:
		return NewRadSecClient(address, *cfg.Upstream.RadSecTLS, timeout, secret)
	default:
		return NewUDPClient(address, timeout, secret)
	}
}

// Run opens both listeners and blocks until ctx is canceled.
func (s *Server) Run(ctx context.Context) error {
	authAddr, err := resolveListen(s.cfg.ListenAuth)
	if err != nil {
		return err
	}
	acctAddr, err := resolveListen(s.cfg.ListenAcct)
	if err != nil {
		return err
	}
	if s.authConn, err = net.ListenUDP("udp", authAddr); err != nil {
		return err
	}
	if s.acctConn, err = net.ListenUDP("udp", acctAddr); err != nil {
		_ = s.authConn.Close()
		return err
	}
	// Reflect the kernel-assigned endpoints so callers binding :0 (tests,
	// dynamic deployments) learn the real ports without a bind/release race.
	s.cfg.ListenAuth = s.authConn.LocalAddr().String()
	s.cfg.ListenAcct = s.acctConn.LocalAddr().String()
	s.log.Info("radguard listening",
		slog.String("auth", s.cfg.ListenAuth),
		slog.String("acct", s.cfg.ListenAcct),
		slog.String("upstream_transport", string(s.cfg.Upstream.Transport)),
	)
	close(s.ready)

	s.wg.Add(3)
	go s.readLoop(ctx, s.authConn, s.auth, true)
	go s.readLoop(ctx, s.acctConn, s.acct, false)
	go s.sweepLoop(ctx)

	<-ctx.Done()
	_ = s.authConn.Close()
	_ = s.acctConn.Close()
	s.wg.Wait()
	_ = s.auth.client.Close()
	_ = s.acct.client.Close()
	return nil
}

// AuthLocalAddr returns the bound auth listener address once Run has started.
func (s *Server) AuthLocalAddr() *net.UDPAddr {
	<-s.ready
	return s.authConn.LocalAddr().(*net.UDPAddr)
}

// AcctLocalAddr returns the bound accounting listener address.
func (s *Server) AcctLocalAddr() *net.UDPAddr {
	<-s.ready
	return s.acctConn.LocalAddr().(*net.UDPAddr)
}

// resolveListen maps a config endpoint to a listen address. An empty string
// or zero port yields an ephemeral port chosen by the kernel.
func resolveListen(endpoint string) (*net.UDPAddr, error) {
	if endpoint == "" {
		return &net.UDPAddr{}, nil
	}
	a, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (s *Server) readLoop(ctx context.Context, conn *net.UDPConn, l *leg, isAuth bool) {
	defer s.wg.Done()
	buf := make([]byte, radius.MaxPacketSize)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.log.Warn("read error", slog.String("leg", l.name), slog.Any("err", err))
			continue
		}
		// Copy out: buf is reused for the next datagram while processing
		// (and any retransmission replay) happens asynchronously.
		dgram := make([]byte, n)
		copy(dgram, buf[:n])
		s.dispatch(ctx, conn, l, src, dgram, isAuth)
	}
}

// dispatch is one datagram's worth of work. It runs on the read goroutine so
// backpressure propagates naturally; per-packet work is lock-light and never
// blocks on human timescales.
func (s *Server) dispatch(ctx context.Context, conn *net.UDPConn, l *leg, src *net.UDPAddr, dgram []byte, isAuth bool) {
	addr, ok := netip.AddrFromSlice(src.IP)
	if !ok {
		return
	}
	addr = addr.Unmap()

	p, err := radius.Parse(dgram)
	if err != nil {
		s.metrics.Inc("radguard_malformed_dropped_total")
		s.log.Warn("malformed datagram dropped",
			slog.String("leg", l.name), slog.String("src", addr.String()), slog.Any("err", err))
		return
	}

	if isAuth {
		s.metrics.Inc("radguard_auth_requests_total")
		s.handleAuth(ctx, conn, l, addr, src, p, dgram)
	} else {
		s.metrics.Inc("radguard_acct_requests_total")
		s.handleAcct(ctx, conn, l, addr, src, p, dgram)
	}
}
