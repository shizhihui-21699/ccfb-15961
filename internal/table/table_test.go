package table

import (
	"net/netip"
	"testing"
	"time"
)

func addr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}

func TestRetransmissionRecognizedAndReuseRejected(t *testing.T) {
	tb := New(time.Minute)
	a := addr("10.0.0.1")
	raw := []byte{1, 9, 0, 20}

	e, retrans, err := tb.LookupOrCreate(a, 9, raw)
	if err != nil || retrans {
		t.Fatalf("first insert: retrans=%v err=%v", retrans, err)
	}
	if e.DownstreamID != 9 {
		t.Fatalf("id = %d", e.DownstreamID)
	}

	// Identical datagram = retransmission.
	e2, retrans, err := tb.LookupOrCreate(a, 9, raw)
	if err != nil || !retrans || e2 != e {
		t.Fatalf("retransmit: retrans=%v err=%v same=%v", retrans, err, e2 == e)
	}
	if e.Retransmits != 1 {
		t.Fatalf("retransmit count = %d", e.Retransmits)
	}

	// Different datagram under live key = ambiguous reuse.
	if _, _, err := tb.LookupOrCreate(a, 9, []byte{1, 9, 0, 21}); err != ErrIDInUse {
		t.Fatalf("want ErrIDInUse, got %v", err)
	}

	// Same identifier from a different source is independent.
	if _, retrans, err := tb.LookupOrCreate(addr("10.0.0.2"), 9, raw); err != nil || retrans {
		t.Fatalf("other source should be independent: %v %v", retrans, err)
	}
}

func TestCompleteAndSweep(t *testing.T) {
	clock := time.Unix(1000, 0)
	tb := New(50 * time.Second)
	tb.now = func() time.Time { return clock }
	a := addr("10.0.0.1")

	e, _, _ := tb.LookupOrCreate(a, 1, []byte{1})
	if !tb.Complete(a, 1, []byte{2, 2, 2}) {
		t.Fatal("complete failed")
	}
	if !e.Completed || len(e.Response) != 3 {
		t.Fatalf("entry not completed: %+v", e)
	}

	// Still fresh: sweep keeps it.
	if dead := tb.Sweep(); len(dead) != 0 {
		t.Fatalf("fresh entry swept: %d", len(dead))
	}

	clock = clock.Add(51 * time.Second)
	dead := tb.Sweep()
	if len(dead) != 1 || tb.Len() != 0 {
		t.Fatalf("sweep = %d, len = %d", len(dead), tb.Len())
	}
}

func TestIDAllocatorLifecycle(t *testing.T) {
	a := NewIDAllocator(0)
	seen := make(map[uint8]bool)
	// Allocate and free one ID; the allocator scans forward, so exhaust the
	// space once to prove a freed ID becomes available again rather than
	// asserting immediate LIFO reuse (which would invite ID predictability).
	first, err := a.Alloc()
	if err != nil {
		t.Fatal(err)
	}
	seen[first] = true
	a.Free(first)

	for i := 0; i < 255; i++ {
		id, err := a.Alloc()
		if err != nil {
			t.Fatalf("alloc %d: %v", i, err)
		}
		seen[id] = true
	}
	// One slot remains: exactly the freed identifier.
	last, err := a.Alloc()
	if err != nil {
		t.Fatalf("final alloc: %v", err)
	}
	if last != first {
		t.Fatalf("freed id %d not returned at exhaustion, got %d", first, last)
	}
	if len(seen) != 256 {
		t.Fatalf("allocator covered %d of 256 identifiers", len(seen))
	}
}

func TestIDAllocatorExhaustion(t *testing.T) {
	a := NewIDAllocator(0)
	for i := 0; i < 256; i++ {
		if _, err := a.Alloc(); err != nil {
			t.Fatalf("alloc %d: %v", i, err)
		}
	}
	if _, err := a.Alloc(); err != ErrNoIdentifier {
		t.Fatalf("want ErrNoIdentifier, got %v", err)
	}
}
