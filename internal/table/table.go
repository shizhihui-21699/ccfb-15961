// Package table tracks in-flight RADIUS exchanges so retransmissions and
// identifier reuse are handled deterministically.
//
// RADIUS identifiers are a single octet, so NASes reuse them aggressively and
// retransmit on their own timers. A security proxy cannot rely on "one ID =
// one request" — it must key state by (source, identifier), recognize an exact
// retransmission, and refuse ambiguous reuse (a different request arriving
// under a live key) rather than forwarding two requests that a response could
// be confused between.
package table

import (
	"errors"
	"net/netip"
	"sync"
	"time"
)

var (
	// ErrIDInUse is returned when a fresh (non-retransmit) request arrives under
	// a source/identifier pair whose exchange has not completed or expired.
	ErrIDInUse = errors.New("radius: identifier reuse while exchange in flight")
)

// Entry is one tracked downstream exchange.
type Entry struct {
	Source       netip.Addr
	DownstreamID uint8

	// DownstreamSecret is the NAS-leg secret captured at first sighting; the
	// re-encryption and response-signing paths use it rather than re-querying
	// configuration, which may change mid-session in staged rollouts.
	DownstreamSecret []byte

	// LastRequest is the most recent raw datagram from the NAS, so an exact
	// retransmission can be resent upstream byte-for-byte without re-parsing.
	LastRequest []byte

	// UpstreamID is the identifier allocated toward the server.
	UpstreamID uint8

	// Response, when present, is the finalized datagram already returned to
	// the NAS. A retransmit arriving after completion gets this exact copy.
	Response  []byte
	Completed bool

	Created     time.Time
	Updated     time.Time
	Retransmits int
}

// key avoids allocating on the hot path: a 16-byte IP plus the port-scoped
// identifier fits in a fixed array (IPv4-mapped IPv6 addresses normalize to
// their 4-byte form via netip).
type key struct {
	addr [16]byte
	id   uint8
}

func makeKey(addr netip.Addr, id uint8) key {
	k := key{id: id}
	a16 := addr.As16()
	copy(k.addr[:], a16[:])
	return k
}

// Table is safe for concurrent use. Auth (UDP/1812) and accounting
// (UDP/1813) flows get separate tables since their identifier spaces are
// independent sockets.
type Table struct {
	mu      sync.Mutex
	entries map[key]*Entry
	idle    time.Duration
	now     func() time.Time
}

// New creates a table whose entries are evicted idle after idleTTL.
func New(idleTTL time.Duration) *Table {
	return &Table{
		entries: make(map[key]*Entry),
		idle:    idleTTL,
		now:     time.Now,
	}
}

// LookupOrCreate returns the existing entry and true when rawRequest is an
// exact retransmission of the datagram already tracked under (addr, id).
// A different payload under a live key returns ErrIDInUse: forwarding it would
// create two server-side exchanges sharing one downstream identifier, which
// is precisely the ambiguity spoofing tooling needs.
//
// On a new key a blank entry is inserted and returned with ok=false; the
// caller then allocates the upstream identifier and fills it via SetUpstreamID.
func (t *Table) LookupOrCreate(addr netip.Addr, id uint8, rawRequest []byte) (*Entry, bool, error) {
	k := makeKey(addr, id)
	t.mu.Lock()
	defer t.mu.Unlock()

	if e, ok := t.entries[k]; ok {
		if bytesEqual(e.LastRequest, rawRequest) {
			e.Retransmits++
			e.Updated = t.now()
			return e, true, nil
		}
		return nil, false, ErrIDInUse
	}

	e := &Entry{
		Source:       addr,
		DownstreamID: id,
		LastRequest:  append([]byte(nil), rawRequest...),
		Created:      t.now(),
		Updated:      t.now(),
	}
	t.entries[k] = e
	return e, false, nil
}

// SetUpstreamID records the identifier allocated toward the server.
func (t *Table) SetUpstreamID(addr netip.Addr, id, upstreamID uint8) bool {
	k := makeKey(addr, id)
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[k]
	if !ok {
		return false
	}
	e.UpstreamID = upstreamID
	return true
}

// SetSecret stores the NAS-leg shared secret for the exchange.
func (t *Table) SetSecret(addr netip.Addr, id uint8, secret []byte) {
	k := makeKey(addr, id)
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.entries[k]; ok {
		e.DownstreamSecret = append([]byte(nil), secret...)
	}
}

// Delete removes an entry unconditionally (used on upstream failure).
func (t *Table) Delete(addr netip.Addr, id uint8) {
	k := makeKey(addr, id)
	t.mu.Lock()
	delete(t.entries, k)
	t.mu.Unlock()
}

// Complete stores the finalized response on the entry and marks the exchange
// done, keeping it around for late NAS retransmits until idle eviction.
func (t *Table) Complete(addr netip.Addr, id uint8, response []byte) bool {
	k := makeKey(addr, id)
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[k]
	if !ok {
		return false
	}
	e.Response = append([]byte(nil), response...)
	e.Completed = true
	e.Updated = t.now()
	return true
}

// Fetch returns a copy-free pointer to the entry for read paths; callers must
// not mutate it outside the table's own methods.
func (t *Table) Fetch(addr netip.Addr, id uint8) (*Entry, bool) {
	k := makeKey(addr, id)
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[k]
	return e, ok
}

// Sweep evicts entries whose last activity is older than the idle TTL. The
// released entries must have their upstream identifiers freed by the caller
// via the returned list, so run sweeps from the proxy which owns the
// allocator.
func (t *Table) Sweep() []*Entry {
	t.mu.Lock()
	defer t.mu.Unlock()
	var dead []*Entry
	now := t.now()
	for k, e := range t.entries {
		if now.Sub(e.Updated) > t.idle {
			dead = append(dead, e)
			delete(t.entries, k)
		}
	}
	return dead
}

// Len reports the number of tracked entries (tests/metrics).
func (t *Table) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
