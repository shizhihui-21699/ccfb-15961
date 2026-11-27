// Package observability provides structured logging and lightweight
// process metrics. Both are stdlib-only on purpose: a RADIUS proxy is
// security infrastructure and should have a trivially auditable dependency
// graph.
package observability

import (
	"log/slog"
	"os"
)

// NewLogger builds a JSON handler writing to stderr. Level debug is opt-in
// via debug=true; production should stay at info so per-packet detail never
// leaks credentials into log aggregation at default verbosity.
func NewLogger(debug bool) *slog.Logger {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	h := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: level,
		// Never log full packets at info level; callers pass extracted,
		// non-secret fields explicitly.
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if a.Key == "shared_secret" || a.Key == "password" || a.Key == "user_password" {
				return slog.String(a.Key, "[REDACTED]")
			}
			return a
		},
	})
	return slog.New(h)
}
