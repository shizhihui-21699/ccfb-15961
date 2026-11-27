package table

import (
	"errors"
	"sync"
)

// ErrNoIdentifier means all 256 RADIUS identifiers are currently in use
// toward one upstream server.
var ErrNoIdentifier = errors.New("radius: upstream identifier space exhausted")

// IDAllocator hands out the one-octet RADIUS identifiers used on a single
// upstream leg. Allocation starts at a random position so identifiers are not
// trivially predictable, then scans linearly; allocation is O(256) worst case
// and O(1) amortized.
type IDAllocator struct {
	mu      sync.Mutex
	used    [256]bool
	cursor  uint8
	started bool
}

// NewIDAllocator seeds the starting cursor via seed (pass a crypto/rand byte).
func NewIDAllocator(seed uint8) *IDAllocator {
	return &IDAllocator{cursor: seed}
}

// Alloc reserves an identifier.
func (a *IDAllocator) Alloc() (uint8, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := 0; i < 256; i++ {
		if !a.started {
			a.started = true
		}
		id := a.cursor
		a.cursor++
		if !a.used[id] {
			a.used[id] = true
			return id, nil
		}
	}
	return 0, ErrNoIdentifier
}

// Free releases an identifier for reuse.
func (a *IDAllocator) Free(id uint8) {
	a.mu.Lock()
	a.used[id] = false
	a.mu.Unlock()
}
