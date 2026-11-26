package session

import (
	"testing"
	"time"
)

func TestRetransmissionCachedResponseAndIDReuseGenerations(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	table := NewTable(Config{PendingTTL: time.Minute, ReplayTTL: 30 * time.Second, Now: now})
	key := NorthKey{Transport: "udp", Addr: "10.0.0.1:5000", ID: 7}

	raw1 := []byte("first-radius-packet")
	tx1, dup, cached, err := table.Begin(BeginInput{North: key, Raw: raw1})
	if err != nil || dup || cached != nil {
		t.Fatalf("first Begin = dup=%v cached=%v err=%v", dup, cached, err)
	}
	id1, err := table.ReserveUpstreamID(tx1.Seq, "up")
	if err != nil {
		t.Fatal(err)
	}

	// Exact same bytes and ID are a retransmission, not a new generation.
	retry, dup, cached, err := table.Begin(BeginInput{North: key, Raw: raw1})
	if err != nil || !dup || cached != nil || retry.Seq != tx1.Seq {
		t.Fatalf("retry = seq %d/%d dup=%v cached=%v err=%v", retry.Seq, tx1.Seq, dup, cached, err)
	}

	// Same header ID but changed authenticator/attributes means ID reuse.
	raw2 := []byte("second-packet-with-different-request-authenticator")
	tx2, dup, _, err := table.Begin(BeginInput{North: key, Raw: raw2})
	if err != nil || dup || tx2.Seq == tx1.Seq {
		t.Fatalf("ID reuse should create a new generation: dup=%v err=%v", dup, err)
	}
	id2, err := table.ReserveUpstreamID(tx2.Seq, "up")
	if err != nil {
		t.Fatal(err)
	}
	if id1 == id2 {
		t.Fatalf("reused northbound ID mapped to same active upstream ID %d", id1)
	}

	if _, err := table.Complete(tx1.Seq, []byte("response-one")); err != nil {
		t.Fatal(err)
	}
	_, dup, cached, _ = table.Begin(BeginInput{North: key, Raw: raw1})
	if !dup || string(cached) != "response-one" {
		t.Fatalf("cached retransmission = dup=%v cached=%q", dup, cached)
	}

	// A late upstream response can still locate tx1 by upstream ID.
	candidates := table.LookupUpstream("up", id1)
	found := false
	for _, c := range candidates {
		if c.Seq == tx1.Seq {
			found = true
		}
	}
	if !found {
		t.Fatal("completed transaction not available for late upstream response")
	}

	// After replay TTL, cleanup removes the completed generation.
	clock = clock.Add(31 * time.Second)
	if removed := table.Cleanup(); removed == 0 {
		t.Fatal("expected expired completed transaction cleanup")
	}
	if _, ok := table.Get(tx1.Seq); ok {
		t.Fatal("tx1 survived cleanup")
	}
	if _, ok := table.Get(tx2.Seq); !ok {
		t.Fatal("active tx2 was incorrectly removed")
	}
}

func TestUpstreamIDExhaustion(t *testing.T) {
	table := NewTable(Config{})
	key := NorthKey{Transport: "udp", Addr: "10.0.0.2:1", ID: 1}
	for i := 0; i < 256; i++ {
		raw := []byte{byte(i), 'x'}
		tx, _, _, err := table.Begin(BeginInput{North: key, Raw: raw})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := table.ReserveUpstreamID(tx.Seq, "up"); err != nil {
			t.Fatalf("reserve %d: %v", i, err)
		}
	}
	tx, _, _, _ := table.Begin(BeginInput{North: key, Raw: []byte("one-too-many")})
	if _, err := table.ReserveUpstreamID(tx.Seq, "up"); err == nil {
		t.Fatal("expected upstream ID exhaustion")
	}
}
