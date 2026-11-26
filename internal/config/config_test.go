package config

import (
	"testing"
)

func TestExampleConfigLoadsWithEnvironmentSecrets(t *testing.T) {
	t.Setenv("RADIUS_UPSTREAM_SECRET", "upstream-secret")
	t.Setenv("RADIUS_LEGACY_SWITCH_SECRET", "legacy")
	t.Setenv("RADIUS_BRANCH_SWITCH_SECRET", "branch")
	t.Setenv("RADIUS_MODERN_WLC_SECRET", "modern")
	t.Setenv("RADIUS_RADSEC_CLIENT_SECRET", "radsec")

	cfg, err := LoadFile("../../configs/radiusguard.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenUDP == "" || cfg.ListenTLS == "" {
		t.Fatal("example should enable UDP and TLS listeners")
	}
	store, err := cfg.PolicyStore()
	if err != nil {
		t.Fatal(err)
	}
	if clients := store.Snapshot(); len(clients) != 4 {
		t.Fatalf("clients = %d, want 4", len(clients))
	}
}

func TestNegativeTTLRejected(t *testing.T) {
	cfg := &Config{
		UpstreamSecret:  "up",
		Clients:         []ClientConfig{{Name: "n", CIDR: "127.0.0.1/32", Secret: "s"}},
		CleanupInterval: duration(-1),
	}
	if err := cfg.applyDefaultsAndValidate(); err == nil {
		t.Fatal("expected negative cleanup interval validation error")
	}
}

func TestParseSingleIP(t *testing.T) {
	n, err := parseNetworkOrIP("10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if ones, _ := n.Mask.Size(); ones != 32 {
		t.Fatalf("mask size = %d, want 32", ones)
	}
	if !n.IP.Equal([]byte{10, 1, 2, 3}) && n.IP.String() != "10.1.2.3" {
		t.Fatalf("unexpected IP %s", n.IP)
	}
}
