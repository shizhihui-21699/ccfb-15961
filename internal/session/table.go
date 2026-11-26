// Package session tracks in-flight RADIUS transactions while correctly
// distinguishing retransmissions from identifier reuse.
package session

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrNoUpstreamIdentifier = errors.New("session: no free upstream RADIUS identifier")
	ErrNotFound             = errors.New("session: transaction not found")
)

const maxID = 256

type Fingerprint [sha256.Size]byte

func FingerprintPacket(raw []byte) Fingerprint {
	return sha256.Sum256(raw)
}

// NorthKey identifies the downstream RADIUS endpoint and header ID. The full
// network address is required because IDs are only unique per endpoint.
type NorthKey struct {
	Transport string // "udp" or "tcp"/"tls"
	Addr      string
	ID        uint8
}

func (k NorthKey) String() string {
	return fmt.Sprintf("%s:%s#%d", k.Transport, k.Addr, k.ID)
}

type UpstreamKey struct {
	Scope string // local UDP socket or RadSec connection pool identifier
	ID    uint8
}

type Tx struct {
	Seq         uint64
	North       NorthKey
	Fingerprint Fingerprint

	ClientName string
	ClientIP   string

	// Carrier is transport-specific response state, such as a TCP/TLS stream.
	// It is treated as opaque by the session table.
	Carrier any

	RequestCode uint8
	RequestAuth [16]byte

	// UpstreamRequestAuth is the authenticator placed in the signed upstream
	// request. It differs from RequestAuth for Accounting/CoA/Disconnect when
	// the proxy rewrites their MD5 authenticator after ID translation.
	UpstreamRequestAuth [16]byte

	// SentProxyState contains exact Proxy-State values sent upstream after
	// policy stripping/rewriting.
	SentProxyState [][]byte

	UpstreamScope string
	UpstreamID    uint8
	UpstreamRaw   []byte

	CreatedAt  time.Time
	LastSeenAt time.Time
	Done       bool
	Response   []byte
	ResponseAt time.Time
}

type Config struct {
	PendingTTL time.Duration
	ReplayTTL  time.Duration
	Now        func() time.Time
}

func (c Config) withDefaults() Config {
	if c.PendingTTL <= 0 {
		c.PendingTTL = 60 * time.Second
	}
	if c.ReplayTTL <= 0 {
		// Long enough to absorb typical NAS retransmits without making ID
		// reuse state survive for a long period.
		c.ReplayTTL = 30 * time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// Table is safe for concurrent use.
type Table struct {
	cfg Config

	mu      sync.RWMutex
	nextSeq uint64
	byNorth map[NorthKey]map[Fingerprint]*Tx
	byUp    map[UpstreamKey]map[uint64]*Tx
	bySeq   map[uint64]*Tx
}

func NewTable(cfg Config) *Table {
	cfg = cfg.withDefaults()
	return &Table{
		cfg:     cfg,
		byNorth: make(map[NorthKey]map[Fingerprint]*Tx),
		byUp:    make(map[UpstreamKey]map[uint64]*Tx),
		bySeq:   make(map[uint64]*Tx),
	}
}

type BeginInput struct {
	North          NorthKey
	Raw            []byte
	RequestCode    uint8
	RequestAuth    [16]byte
	ClientName     string
	ClientIP       string
	Carrier        any
	SentProxyState [][]byte
}

// Begin finds an exact retransmission or starts a new generation. A reused ID
// with different packet bytes gets its own transaction and upstream ID; old
// state remains available for late responses until TTL expiry.
//
// If cachedResponse is non-nil, the caller should replay it immediately.
// If duplicate is true and cachedResponse is nil, the transaction is still in
// flight and the caller may retransmit tx.UpstreamRaw.
func (t *Table) Begin(in BeginInput) (Tx, bool, []byte, error) {
	if len(in.Raw) == 0 {
		return Tx{}, false, nil, errors.New("session: empty request")
	}
	fp := FingerprintPacket(in.Raw)
	now := t.cfg.Now()

	t.mu.Lock()
	defer t.mu.Unlock()

	if bucket := t.byNorth[in.North]; bucket != nil {
		if old := bucket[fp]; old != nil {
			if in.Carrier != nil {
				old.Carrier = in.Carrier
			}
			if old.Done && now.Sub(old.ResponseAt) <= t.cfg.ReplayTTL {
				old.LastSeenAt = now
				return cloneTx(old), true, append([]byte(nil), old.Response...), nil
			}
			if !old.Done && now.Sub(old.CreatedAt) <= t.cfg.PendingTTL {
				old.LastSeenAt = now
				return cloneTx(old), true, nil, nil
			}
			t.deleteLocked(old)
		}
	}

	t.nextSeq++
	tx := &Tx{
		Seq:            t.nextSeq,
		North:          in.North,
		Fingerprint:    fp,
		ClientName:     in.ClientName,
		ClientIP:       in.ClientIP,
		Carrier:        in.Carrier,
		RequestCode:    in.RequestCode,
		RequestAuth:    in.RequestAuth,
		SentProxyState: cloneBytesSlice(in.SentProxyState),
		CreatedAt:      now,
		LastSeenAt:     now,
	}
	if bucket := t.byNorth[in.North]; bucket == nil {
		t.byNorth[in.North] = map[Fingerprint]*Tx{fp: tx}
	} else {
		bucket[fp] = tx
	}
	t.bySeq[tx.Seq] = tx
	return cloneTx(tx), false, nil, nil
}

// ReserveUpstreamID allocates an ID not used by an unexpired pending
// transaction on scope and binds it to seq. The exact request bytes can be
// stored later with StoreUpstreamRequest after signing.
func (t *Table) ReserveUpstreamID(seq uint64, scope string) (uint8, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tx := t.bySeq[seq]
	if tx == nil {
		return 0, ErrNotFound
	}
	now := t.cfg.Now()
	for id := 0; id < maxID; id++ {
		key := UpstreamKey{Scope: scope, ID: uint8(id)}
		busy := false
		for _, candidate := range t.byUp[key] {
			if candidate.Seq == seq {
				continue
			}
			if !candidate.Done && now.Sub(candidate.CreatedAt) <= t.cfg.PendingTTL {
				busy = true
				break
			}
		}
		if !busy {
			tx.UpstreamScope = scope
			tx.UpstreamID = uint8(id)
			bucket := t.byUp[key]
			if bucket == nil {
				bucket = make(map[uint64]*Tx)
				t.byUp[key] = bucket
			}
			bucket[tx.Seq] = tx
			return uint8(id), nil
		}
	}
	return 0, ErrNoUpstreamIdentifier
}

// StoreUpstreamRequest records the exact signed bytes sent upstream.
func (t *Table) StoreUpstreamRequest(seq uint64, scope string, id uint8, raw []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	tx := t.bySeq[seq]
	if tx == nil {
		return ErrNotFound
	}
	tx.UpstreamScope = scope
	tx.UpstreamID = id
	tx.UpstreamRaw = append([]byte(nil), raw...)
	if len(raw) >= 20 {
		copy(tx.UpstreamRequestAuth[:], raw[4:20])
	}
	key := UpstreamKey{Scope: scope, ID: id}
	bucket := t.byUp[key]
	if bucket == nil {
		bucket = make(map[uint64]*Tx)
		t.byUp[key] = bucket
	}
	bucket[tx.Seq] = tx
	return nil
}

// BindNewUpstreamID allocates an ID not used by an unexpired pending
// transaction on scope, then stores the request bytes.
func (t *Table) BindNewUpstreamID(seq uint64, scope string, raw []byte) (uint8, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tx := t.bySeq[seq]
	if tx == nil {
		return 0, ErrNotFound
	}
	now := t.cfg.Now()
	for id := 0; id < maxID; id++ {
		key := UpstreamKey{Scope: scope, ID: uint8(id)}
		busy := false
		for _, candidate := range t.byUp[key] {
			if !candidate.Done && now.Sub(candidate.CreatedAt) <= t.cfg.PendingTTL {
				busy = true
				break
			}
		}
		if !busy {
			tx.UpstreamScope = scope
			tx.UpstreamID = uint8(id)
			tx.UpstreamRaw = append([]byte(nil), raw...)
			bucket := t.byUp[key]
			if bucket == nil {
				bucket = make(map[uint64]*Tx)
				t.byUp[key] = bucket
			}
			bucket[tx.Seq] = tx
			return uint8(id), nil
		}
	}
	return 0, ErrNoUpstreamIdentifier
}

// LookupUpstream returns transaction snapshots for an upstream response ID.
// Callers must cryptographically match Response Authenticator/MA rather than
// trusting the ID alone.
func (t *Table) LookupUpstream(scope string, id uint8) []Tx {
	t.mu.RLock()
	defer t.mu.RUnlock()
	now := t.cfg.Now()
	var out []Tx
	for _, tx := range t.byUp[UpstreamKey{Scope: scope, ID: id}] {
		if now.Sub(tx.CreatedAt) <= t.cfg.PendingTTL+t.cfg.ReplayTTL {
			out = append(out, cloneTx(tx))
		}
	}
	return out
}

func (t *Table) Get(seq uint64) (Tx, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	tx := t.bySeq[seq]
	if tx == nil {
		return Tx{}, false
	}
	return cloneTx(tx), true
}

// Complete caches the translated downstream response.
func (t *Table) Complete(seq uint64, downstreamRaw []byte) (Tx, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tx := t.bySeq[seq]
	if tx == nil {
		return Tx{}, ErrNotFound
	}
	now := t.cfg.Now()
	tx.Done = true
	tx.ResponseAt = now
	tx.LastSeenAt = now
	tx.Response = append([]byte(nil), downstreamRaw...)
	return cloneTx(tx), nil
}

func cloneTx(tx *Tx) Tx {
	c := *tx
	c.SentProxyState = cloneBytesSlice(tx.SentProxyState)
	c.UpstreamRaw = append([]byte(nil), tx.UpstreamRaw...)
	c.Response = append([]byte(nil), tx.Response...)
	return c
}

// Cleanup removes expired generations. It is safe to call periodically.
func (t *Table) Cleanup() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.cfg.Now()
	removed := 0
	for _, tx := range t.bySeq {
		expired := false
		if tx.Done {
			expired = now.Sub(tx.ResponseAt) > t.cfg.ReplayTTL
		} else {
			expired = now.Sub(tx.CreatedAt) > t.cfg.PendingTTL
		}
		if expired {
			t.deleteLocked(tx)
			removed++
		}
	}
	return removed
}

func (t *Table) deleteLocked(tx *Tx) {
	if bucket := t.byNorth[tx.North]; bucket != nil {
		delete(bucket, tx.Fingerprint)
		if len(bucket) == 0 {
			delete(t.byNorth, tx.North)
		}
	}
	if tx.UpstreamScope != "" {
		key := UpstreamKey{Scope: tx.UpstreamScope, ID: tx.UpstreamID}
		if bucket := t.byUp[key]; bucket != nil {
			delete(bucket, tx.Seq)
			if len(bucket) == 0 {
				delete(t.byUp, key)
			}
		}
	}
	delete(t.bySeq, tx.Seq)
}

type Stats struct {
	Transactions int
	Pending      int
	Completed    int
	NorthKeys    int
}

func (t *Table) Stats() Stats {
	t.mu.RLock()
	defer t.mu.RUnlock()
	s := Stats{Transactions: len(t.bySeq), NorthKeys: len(t.byNorth)}
	for _, tx := range t.bySeq {
		if tx.Done {
			s.Completed++
		} else {
			s.Pending++
		}
	}
	return s
}

func cloneBytesSlice(in [][]byte) [][]byte {
	if in == nil {
		return nil
	}
	out := make([][]byte, len(in))
	for i := range in {
		out[i] = append([]byte(nil), in[i]...)
	}
	return out
}
