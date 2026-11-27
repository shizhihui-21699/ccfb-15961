// Package proxy contains the forwarding core: a UDP/RadSec RADIUS proxy that
// terminates and re-originates every RADIUS hop, enforcing
// Message-Authenticator policy and collision heuristics in both directions.
package proxy

import (
	"context"
	"crypto/rand"

	"radguard/internal/radius"
	"radguard/internal/table"
)

// Exchange is one request/response interaction on an upstream leg. Clients
// own identifier allocation internally; the caller supplies the desired
// identifier (from the table allocator) so session mapping stays consistent.
//
// Implementations must:
//   - retry the exact same datagram up to retries times on timeout,
//   - only return a packet whose code/identifier matches the request,
//   - be safe for concurrent use.
type Client interface {
	Exchange(ctx context.Context, req *radius.Packet, raw []byte, retries int) (*radius.Packet, []byte, error)
	Close() error
}

// Clients bundles the upstream transports for the two RADIUS ports. They are
// separate clients because auth (1812) and accounting (1813) have independent
// identifier spaces and, in RadSec, typically separate TLS connections.
type Clients struct {
	Auth Client
	Acct Client
}

// allocators are kept one per client/leg.
func newAllocators() (*table.IDAllocator, *table.IDAllocator) {
	var seed [2]byte
	// Failure of crypto/rand makes the whole process unable to operate safely;
	// callers initialize at startup and surface the error.
	if _, err := rand.Read(seed[:]); err != nil {
		panic(err)
	}
	return table.NewIDAllocator(seed[0]), table.NewIDAllocator(seed[1])
}
