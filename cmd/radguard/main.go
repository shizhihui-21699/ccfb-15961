// Command radguard is the RADIUS security proxy: it sits between NAS devices
// (switches, WLCs, BRAS) and the RADIUS authentication/accounting server,
// enforcing Message-Authenticator use, detecting Blast-RADIUS collision
// artifacts (CVE-2024-3596) and optionally upgrading the server leg to RadSec.
package main

import (
	"context"
	"flag"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"radguard/internal/config"
	"radguard/internal/observability"
	"radguard/internal/proxy"
)

func main() {
	cfgPath := flag.String("config", "configs/config.json", "path to configuration file")
	debug := flag.Bool("debug", false, "enable debug logging")
	flag.Parse()

	log := observability.NewLogger(*debug)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Error("configuration error", "err", err)
		os.Exit(2)
	}

	metrics := observability.NewMetrics()
	if cfg.MetricsListen != "" {
		srv := &http.Server{
			Addr:              cfg.MetricsListen,
			Handler:           metrics.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			log.Info("metrics listener starting", "addr", cfg.MetricsListen)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Error("metrics listener failed", "err", err)
			}
		}()
	}

	srv, err := proxy.New(cfg, log, metrics)
	if err != nil {
		log.Error("proxy initialization failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := srv.Run(ctx); err != nil {
		log.Error("proxy terminated with error", "err", err)
		os.Exit(1)
	}
	log.Info("radguard stopped cleanly")
}
