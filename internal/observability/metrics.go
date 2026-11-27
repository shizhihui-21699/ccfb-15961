package observability

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
)

// Metrics is a flat registry of monotonic counters and gauges. It exposes a
// Prometheus-compatible text rendering without pulling in a client library.
type Metrics struct {
	mu       sync.RWMutex
	counters map[string]*int64
	gauges   map[string]*int64
	help     map[string]string
}

// NewMetrics creates an empty registry and registers the standard proxy
// counters used throughout the codebase.
func NewMetrics() *Metrics {
	m := &Metrics{
		counters: make(map[string]*int64),
		gauges:   make(map[string]*int64),
		help:     make(map[string]string),
	}
	for name, help := range map[string]string{
		"radguard_auth_requests_total":       "Access-Request datagrams received from NASes",
		"radguard_acct_requests_total":       "Accounting-Request datagrams received from NASes",
		"radguard_retransmits_total":         "Exact retransmissions recognized and replayed",
		"radguard_id_reuse_dropped_total":    "Dropped ambiguous identifier reuse",
		"radguard_unknown_nas_dropped_total": "Dropped packets from unconfigured source addresses",
		"radguard_malformed_dropped_total":   "Dropped datagrams failing codec validation",
		"radguard_ma_verified_total":         "Message-Authenticator HMAC checks that succeeded",
		"radguard_ma_failed_total":           "Message-Authenticator present but invalid (attack signature)",
		"radguard_ma_missing_total":          "Packets without Message-Authenticator",
		"radguard_policy_drops_total":        "Packets dropped by per-NAS enforcement policy",
		"radguard_heuristic_findings_total":  "Blast-RADIUS heuristic findings, by rule and severity",
		"radguard_upstream_timeouts_total":   "Upstream exchanges that exhausted retries",
		"radguard_auth_responses_total":      "Upstream auth responses relayed, by code",
		"radguard_acct_responses_total":      "Upstream accounting responses relayed",
		"radguard_synth_reject_total":        "Locally synthesized Access-Reject responses",
	} {
		m.help[name] = help
		m.counters[name] = new(int64)
	}
	for name, help := range map[string]string{
		"radguard_inflight_sessions": "Currently tracked downstream sessions",
	} {
		m.help[name] = help
		m.gauges[name] = new(int64)
	}
	return m
}

// Inc increments a counter by one, creating it on first use.
func (m *Metrics) Inc(name string) { m.Add(name, 1) }

// Add adds delta to a counter.
func (m *Metrics) Add(name string, delta int64) {
	m.mu.RLock()
	c, ok := m.counters[name]
	m.mu.RUnlock()
	if !ok {
		m.mu.Lock()
		if c, ok = m.counters[name]; !ok {
			c = new(int64)
			m.counters[name] = c
		}
		m.mu.Unlock()
	}
	atomic.AddInt64(c, delta)
}

// SetGauge writes a gauge value.
func (m *Metrics) SetGauge(name string, v int64) {
	m.mu.RLock()
	g, ok := m.gauges[name]
	m.mu.RUnlock()
	if !ok {
		m.mu.Lock()
		if g, ok = m.gauges[name]; !ok {
			g = new(int64)
			m.gauges[name] = g
		}
		m.mu.Unlock()
	}
	atomic.StoreInt64(g, v)
}

// Handler serves /metrics (text) and /healthz (always 200 while running).
func (m *Metrics) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = io.WriteString(w, m.Render())
	})
	return mux
}

// Render emits the text exposition format.
func (m *Metrics) Render() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	names := make([]string, 0, len(m.counters)+len(m.gauges))
	for n := range m.counters {
		names = append(names, n)
	}
	for n := range m.gauges {
		names = append(names, n)
	}
	sort.Strings(names)

	out := ""
	for _, n := range names {
		if help, ok := m.help[n]; ok {
			out += fmt.Sprintf("# HELP %s %s\n", n, help)
		}
		if c, ok := m.counters[n]; ok {
			out += fmt.Sprintf("# TYPE %s counter\n%s %d\n", n, n, atomic.LoadInt64(c))
		}
		if g, ok := m.gauges[n]; ok {
			out += fmt.Sprintf("# TYPE %s gauge\n%s %d\n", n, n, atomic.LoadInt64(g))
		}
	}
	return out
}
