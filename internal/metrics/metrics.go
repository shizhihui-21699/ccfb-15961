// Package metrics contains a tiny dependency-free metrics registry.
package metrics

import (
	"encoding/json"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type Registry struct {
	started  time.Time
	mu       sync.RWMutex
	counters map[string]*atomic.Int64
}

func New() *Registry {
	return &Registry{started: time.Now(), counters: make(map[string]*atomic.Int64)}
}

func (r *Registry) Inc(name string) { r.Add(name, 1) }

func (r *Registry) Add(name string, n int64) {
	if r == nil {
		return
	}
	r.mu.RLock()
	c := r.counters[name]
	r.mu.RUnlock()
	if c == nil {
		r.mu.Lock()
		c = r.counters[name]
		if c == nil {
			c = &atomic.Int64{}
			r.counters[name] = c
		}
		r.mu.Unlock()
	}
	c.Add(n)
}

func (r *Registry) Snapshot() map[string]int64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]int64, len(r.counters)+1)
	for k, c := range r.counters {
		out[k] = c.Load()
	}
	return out
}

type snapshotResponse struct {
	StartedAt time.Time        `json:"started_at"`
	Uptime    string           `json:"uptime"`
	Counters  map[string]int64 `json:"counters"`
}

func (r *Registry) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	snap := r.Snapshot()
	keys := make([]string, 0, len(snap))
	for k := range snap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ordered := make(map[string]int64, len(snap))
	for _, k := range keys {
		ordered[k] = snap[k]
	}
	_ = json.NewEncoder(w).Encode(snapshotResponse{
		StartedAt: r.started,
		Uptime:    time.Since(r.started).Truncate(time.Second).String(),
		Counters:  ordered,
	})
}
