// Command radius-guard is a gradual-enforcement RADIUS security proxy.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"radiusguard/internal/config"
	"radiusguard/internal/metrics"
	"radiusguard/internal/policy"
	"radiusguard/internal/proxy"
)

func main() {
	configPath := flag.String("config", "configs/radiusguard.json", "path to JSON configuration")
	flag.Parse()

	cfg, err := config.LoadFile(*configPath)
	if err != nil {
		slog.Error("load configuration", "path", *configPath, "err", err)
		os.Exit(2)
	}

	logger := newLogger(cfg.LogLevel)
	registry := metrics.New()
	store, err := cfg.PolicyStore()
	if err != nil {
		logger.Error("build policy", "err", err)
		os.Exit(2)
	}

	p := proxy.New(proxy.Config{
		Policies:                store,
		UpstreamSecret:          []byte(cfg.UpstreamSecret),
		UpstreamTransport:       cfg.UpstreamTransport,
		AllowProxyStateMismatch: cfg.AllowProxyStateMismatch,
		Session:                 cfg.SessionConfig(),
		Logger:                  logger,
		Metrics:                 registry,
	})

	var udpUp *proxy.UDPUpstream
	var tlsUp *proxy.ReconnectingTLSUpstream
	switch cfg.UpstreamTransport {
	case "udp":
		udpUp, err = proxy.DialUDPUpstream(cfg.UpstreamUDP)
		if err != nil {
			logger.Error("dial UDP upstream", "addr", cfg.UpstreamUDP, "err", err)
			os.Exit(1)
		}
		p.SetUpstream(udpUp)
		go udpUp.ServeResponses(p)
		defer udpUp.Close()
		logger.Info("upstream RADIUS/UDP ready", "addr", cfg.UpstreamUDP)
	case "tls":
		tlsCfg, err := cfg.UpstreamTLSConfig()
		if err != nil {
			logger.Error("build upstream TLS config", "err", err)
			os.Exit(2)
		}
		tlsUp = proxy.NewReconnectingTLSUpstream(cfg.UpstreamTLS, tlsCfg, logger)
		p.SetUpstream(tlsUp)
		go tlsUp.Serve(p)
		defer tlsUp.Close()
		logger.Info("upstream RadSec/TLS connector ready", "addr", cfg.UpstreamTLS)
	}

	var udpServer *proxy.UDPServer
	if cfg.ListenUDP != "" {
		udpServer, err = proxy.ListenUDP(cfg.ListenUDP, p)
		if err != nil {
			logger.Error("listen UDP", "addr", cfg.ListenUDP, "err", err)
			os.Exit(1)
		}
		defer udpServer.Close()
		logger.Info("listening RADIUS/UDP", "addr", cfg.ListenUDP)
	}

	var tcpServer *proxy.TLSServer
	if cfg.ListenTCP != "" {
		tcpServer, err = proxy.ListenTCP(cfg.ListenTCP, p)
		if err != nil {
			logger.Error("listen TCP", "addr", cfg.ListenTCP, "err", err)
			os.Exit(1)
		}
		defer tcpServer.Close()
		logger.Info("listening RADIUS/TCP", "addr", cfg.ListenTCP)
	}

	var tlsServer *proxy.TLSServer
	if cfg.ListenTLS != "" {
		tlsCfg, err := cfg.ServerTLSConfig()
		if err != nil {
			logger.Error("build server TLS config", "err", err)
			os.Exit(2)
		}
		tlsServer, err = proxy.ListenTLS(cfg.ListenTLS, tlsCfg, p)
		if err != nil {
			logger.Error("listen RadSec/TLS", "addr", cfg.ListenTLS, "err", err)
			os.Exit(1)
		}
		defer tlsServer.Close()
		logger.Info("listening RadSec/TLS", "addr", cfg.ListenTLS)
	}

	admin := startAdmin(cfg.AdminAddr, registry, p)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = admin.Shutdown(ctx)
	}()

	cleanupDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(cfg.CleanupInterval.Std())
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				removed := p.Table().Cleanup()
				if removed > 0 {
					logger.Debug("cleaned expired RADIUS transactions", "removed", removed)
				}
			case <-cleanupDone:
				return
			}
		}
	}()
	defer close(cleanupDone)

	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	go reloadOnSIGHUP(*configPath, store, logger, sighup)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	sig := <-stop
	logger.Info("shutting down", "signal", sig.String())
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}

func startAdmin(addr string, registry *metrics.Registry, p *proxy.Proxy) *http.Server {
	if addr == "" {
		addr = "127.0.0.1:19120"
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", registry)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		// The process is ready once at least one listener exists. Listeners are
		// started before this admin endpoint accepts traffic.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.HandleFunc("/state", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"running"}` + "\n"))
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("admin server failed", "addr", addr, "err", err)
		}
	}()
	return srv
}

func reloadOnSIGHUP(path string, store *policy.Store, logger *slog.Logger, ch <-chan os.Signal) {
	for range ch {
		cfg, err := config.LoadFile(path)
		if err != nil {
			logger.Error("SIGHUP reload rejected: configuration invalid", "err", err)
			continue
		}
		next, err := cfg.PolicyStore()
		if err != nil {
			logger.Error("SIGHUP reload rejected: policy invalid", "err", err)
			continue
		}
		if err := store.Replace(next.Snapshot()); err != nil {
			logger.Error("SIGHUP reload failed", "err", err)
			continue
		}
		logger.Info("policy reloaded", "clients", len(next.Snapshot()))
	}
}
