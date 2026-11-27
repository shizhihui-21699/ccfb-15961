package proxy

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"radguard/internal/detect"
)

// reportFinding converts a detector indicator into a structured log line and
// metrics. Findings never contain attribute values, only lengths and counts,
// so they are safe to emit at default log level.
func (s *Server) reportFinding(addr netip.Addr, f detect.Finding) {
	s.metrics.Inc("radguard_heuristic_findings_total")
	attrs := []slog.Attr{
		slog.String("rule", f.RuleID),
		slog.String("severity", string(f.Severity)),
		slog.String("direction", string(f.Direction)),
		slog.String("code", f.Code.String()),
		slog.String("src", addr.String()),
		slog.String("message", f.Message),
	}
	switch f.Severity {
	case detect.SeverityCritical:
		s.log.LogAttrs(context.Background(), slog.LevelError, "blast-radius indicator", attrs...)
	case detect.SeverityWarning:
		s.log.LogAttrs(context.Background(), slog.LevelWarn, "blast-radius indicator", attrs...)
	default:
		s.log.LogAttrs(context.Background(), slog.LevelInfo, "blast-radius indicator", attrs...)
	}
}

// sweepLoop periodically evicts idle sessions and frees the upstream
// identifiers they held. Without this, a NAS that never retransmits a dead
// exchange would leak one of the 256 identifiers per stalled session.
func (s *Server) sweepLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(s.cfg.SweepInterval.Std())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.sweep(s.auth)
			s.sweep(s.acct)
		}
	}
}

func (s *Server) sweep(l *leg) {
	dead := l.sessions.Sweep()
	for _, e := range dead {
		l.allocator.Free(e.UpstreamID)
	}
	if len(dead) > 0 {
		s.log.Debug("swept idle sessions",
			slog.String("leg", l.name), slog.Int("evicted", len(dead)))
	}
	s.metrics.SetGauge("radguard_inflight_sessions", int64(l.sessions.Len()))
}
