package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func mustIP(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const baseConfig = `{
  "upstream": {"transport": "udp", "auth_address": "10.0.0.2:1812", "shared_secret": "up"},
  "default_policy": "monitor",
  "nases": [
    {"prefix": "10.1.0.0/16", "shared_secret": "legacy", "policy": "monitor"},
    {"prefix": "10.1.2.3", "shared_secret": "strict-dev", "policy": "strict"}
  ],
  "nas_policies": [
    {"prefix": "10.1.2.0/24", "policy": "relaxed"}
  ]
}`

func TestLoadAndPolicyPrecedence(t *testing.T) {
	c, err := Load(writeTemp(t, baseConfig))
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	// Explicit nas_policies override wins for any address in its /24.
	if got := c.PolicyFor(mustIP("10.1.2.3")); got != PolicyRelaxed {
		t.Fatalf("policy = %q, want relaxed", got)
	}
	// Host inside /16 but outside the override /24 falls back to the NASes
	// entry's own policy (monitor on the /16 here).
	if got := c.PolicyFor(mustIP("10.1.9.9")); got != PolicyMonitor {
		t.Fatalf("policy = %q, want monitor", got)
	}
	// Unknown address falls back to default.
	if got := c.PolicyFor(mustIP("192.0.2.7")); got != PolicyMonitor {
		t.Fatalf("default policy = %q", got)
	}

	sec, ok := c.NASFor(mustIP("10.1.2.3"))
	if !ok || sec != "strict-dev" {
		t.Fatalf("secret = %q ok=%v", sec, ok)
	}
	if _, ok := c.NASFor(mustIP("192.0.2.7")); ok {
		t.Fatal("unknown NAS must not resolve without default secret")
	}
}

func TestRejectsBadRadSec(t *testing.T) {
	body := `{
      "upstream": {
        "transport": "radsec", "auth_address": "h:2083", "shared_secret": "x",
        "radsec_tls": {"ca_cert_file": "a", "cert_file": "b", "key_file": "c",
                        "server_name": "h", "insecure_skip_verify": true}
      }
    }`
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected validation error for insecure radsec")
	}
}

func TestRejectsUnknownFieldAndPolicy(t *testing.T) {
	body := `{"upstream": {"auth_address": "a:1", "shared_secret": "x"}, "bogus": 1}`
	if _, err := Load(writeTemp(t, body)); err == nil {
		t.Fatal("expected unknown-field rejection")
	}
	body2 := `{"upstream": {"auth_address": "a:1", "shared_secret": "x"}, "default_policy": "nope"}`
	if _, err := Load(writeTemp(t, body2)); err == nil {
		t.Fatal("expected bad policy rejection")
	}
}
