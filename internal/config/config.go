// Package config defines the proxy's on-disk configuration and the
// per-device enforcement policy that lets an operator roll Message-Authenticator
// enforcement out one switch at a time without cutting off legacy hardware.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"
)

// Policy is the enforcement posture for one NAS or for the default class.
type Policy string

const (
	// PolicyMonitor forwards everything and only logs violations. This must be
	// the initial state for every legacy device so discovery never causes an
	// outage.
	PolicyMonitor Policy = "monitor"
	// PolicyRelaxed requires MA only where the standards already make it
	// mandatory: any packet carrying EAP. Legacy PAP/CHAP without MA still
	// passes, relying on detector heuristics.
	PolicyRelaxed Policy = "relaxed"
	// PolicyStrict rejects every authentication packet that lacks a valid
	// Message-Authenticator. Move a NAS here only after monitor logs prove it
	// emits one (or after firmware that adds support).
	PolicyStrict Policy = "strict"
)

// UpstreamTransport selects how the proxy reaches the RADIUS server.
type UpstreamTransport string

const (
	TransportUDP    UpstreamTransport = "udp"
	TransportRadSec UpstreamTransport = "radsec" // RADIUS over TLS over TCP, RFC 6614
)

// Config is the full proxy configuration.
type Config struct {
	// ListenAuth / ListenAcct are local UDP endpoints facing the NASes.
	ListenAuth string `json:"listen_auth"`
	ListenAcct string `json:"listen_acct"`

	Upstream Upstream `json:"upstream"`

	// DefaultPolicy applies to NASes not matched by a NASPolicies entry.
	DefaultPolicy Policy `json:"default_policy"`

	// NASes lists every RADIUS client the proxy accepts packets from, each
	// with its own shared secret. A RADIUS proxy terminates each hop, so the
	// downstream (NAS<->proxy) secret is always distinct from the upstream
	// (proxy<->server) secret. Longest-prefix match wins.
	NASes []NASEntry `json:"nases"`

	// DefaultNASSecret, when set, is used for source addresses that match no
	// NASes entry. Leave unset to fail closed: unknown sources are dropped.
	DefaultNASSecret string `json:"default_nas_secret,omitempty"`

	// NASPolicies is an optional ordered match list; longest prefix wins.
	// Entries here override the policy embedded in a NASes match.
	NASPolicies []NASPolicy `json:"nas_policies"`

	// StripProxyState removes Proxy-State (33) from upstream responses before
	// they reach NASes on a direct leg. Default true: the attribute is the
	// primary collision sink and is meaningless without a real proxy chain.
	StripProxyState *bool `json:"strip_proxy_state"`

	// UpstreamRequireMA makes the proxy add (or verify) Message-Authenticator
	// on every upstream leg. Default true. Only disable for an upstream server
	// known to reject MA, and compensate with RadSec transport.
	UpstreamRequireMA *bool `json:"upstream_require_ma"`

	// InjectMADownstream adds an MA the NAS can verify even when it never sent
	// one. Harmless to MA-ignorant devices; useful once firmware supports it.
	InjectMADownstream bool `json:"inject_ma_downstream"`

	// DropOnCriticalHeuristic turns critical detector findings (e.g. double
	// Proxy-State) into drops regardless of policy.
	DropOnCriticalHeuristic bool `json:"drop_on_critical_heuristic"`

	// Timeouts and retransmission toward the upstream.
	UpstreamTimeout Duration `json:"upstream_timeout"`
	UpstreamRetries int      `json:"upstream_retries"`
	SessionIdleTTL  Duration `json:"session_idle_ttl"`
	SweepInterval   Duration `json:"sweep_interval"`

	// MetricsListen, when set, serves /metrics and /healthz over HTTP.
	MetricsListen string `json:"metrics_listen"`
}

// Upstream describes the authentication/accounting server.
type Upstream struct {
	Transport    UpstreamTransport `json:"transport"`
	AuthAddress  string            `json:"auth_address"`
	AcctAddress  string            `json:"acct_address"`
	SharedSecret string            `json:"shared_secret"`
	RadSecTLS    *TLSConfig        `json:"radsec_tls,omitempty"`
}

// TLSConfig holds RadSec material. Key material paths are referenced rather
// than embedded; the on-disk JSON must be mode 0600 and is excluded from VCS
// via .gitignore patterns.
type TLSConfig struct {
	CACertFile string `json:"ca_cert_file"`
	CertFile   string `json:"cert_file"`
	KeyFile    string `json:"key_file"`
	ServerName string `json:"server_name"`
	// InsecureSkipVerify exists only for lab interop; production validation
	// rejects a config that enables it.
	InsecureSkipVerify bool `json:"insecure_skip_verify"`
}

// NASPolicy binds a policy to a source address or prefix.
type NASPolicy struct {
	Prefix string `json:"prefix"` // single IP (e.g. "10.0.0.1") or CIDR
	Policy Policy `json:"policy"`

	parsed netip.Prefix
}

// NASEntry is one accepted RADIUS client with its hop secret and optional
// per-device policy override.
type NASEntry struct {
	Prefix       string `json:"prefix"`
	SharedSecret string `json:"shared_secret"`
	Policy       Policy `json:"policy,omitempty"`

	parsed netip.Prefix
}

// Duration wraps time.Duration for JSON as "2s" strings.
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d Duration) Std() time.Duration { return time.Duration(d) }

// Load reads, parses and validates a configuration file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: parse: %w", err)
	}
	if err := c.setDefaults(); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Normalize fills defaults and parses prefixes on an already-decoded config.
// It exists for programmatic construction (tests, embedded control planes)
// that bypass Load; Load itself calls the same underlying routine.
func (c *Config) Normalize() error {
	if err := c.setDefaults(); err != nil {
		return err
	}
	return c.Validate()
}

func (c *Config) setDefaults() error {
	if c.ListenAuth == "" {
		c.ListenAuth = "0.0.0.0:1812"
	}
	if c.ListenAcct == "" {
		c.ListenAcct = "0.0.0.0:1813"
	}
	if c.DefaultPolicy == "" {
		c.DefaultPolicy = PolicyMonitor
	}
	if c.Upstream.Transport == "" {
		c.Upstream.Transport = TransportUDP
	}
	if c.UpstreamTimeout == 0 {
		c.UpstreamTimeout = Duration(2 * time.Second)
	}
	if c.UpstreamRetries == 0 {
		c.UpstreamRetries = 3
	}
	if c.SessionIdleTTL == 0 {
		c.SessionIdleTTL = Duration(60 * time.Second)
	}
	if c.SweepInterval == 0 {
		c.SweepInterval = Duration(10 * time.Second)
	}
	if c.UpstreamRequireMA == nil {
		t := true
		c.UpstreamRequireMA = &t
	}
	for i := range c.NASPolicies {
		np := &c.NASPolicies[i]
		p, err := parsePrefix(np.Prefix)
		if err != nil {
			return fmt.Errorf("config: nas_policies[%d] %q: %w", i, np.Prefix, err)
		}
		np.parsed = p
	}
	for i := range c.NASes {
		np := &c.NASes[i]
		p, err := parsePrefix(np.Prefix)
		if err != nil {
			return fmt.Errorf("config: nases[%d] %q: %w", i, np.Prefix, err)
		}
		np.parsed = p
		if np.Policy != "" {
			switch np.Policy {
			case PolicyMonitor, PolicyRelaxed, PolicyStrict:
			default:
				return fmt.Errorf("config: nases[%d] unknown policy %q", i, np.Policy)
			}
		}
		if np.SharedSecret == "" {
			return fmt.Errorf("config: nases[%d] shared_secret is required", i)
		}
	}
	if c.StripProxyState == nil {
		t := true
		c.StripProxyState = &t
	}
	return nil
}

// Validate checks cross-field invariants.
func (c *Config) Validate() error {
	switch c.DefaultPolicy {
	case PolicyMonitor, PolicyRelaxed, PolicyStrict:
	default:
		return fmt.Errorf("config: unknown default_policy %q", c.DefaultPolicy)
	}
	for i, np := range c.NASPolicies {
		switch np.Policy {
		case PolicyMonitor, PolicyRelaxed, PolicyStrict:
		default:
			return fmt.Errorf("config: nas_policies[%d] unknown policy %q", i, np.Policy)
		}
	}
	if c.Upstream.SharedSecret == "" {
		return errors.New("config: upstream.shared_secret is required")
	}
	if c.Upstream.AuthAddress == "" {
		return errors.New("config: upstream.auth_address is required")
	}
	switch c.Upstream.Transport {
	case TransportUDP:
	case TransportRadSec:
		if c.Upstream.RadSecTLS == nil {
			return errors.New("config: radsec transport requires radsec_tls block")
		}
		t := c.Upstream.RadSecTLS
		if t.InsecureSkipVerify {
			return errors.New("config: radsec_tls.insecure_skip_verify must not be enabled in production")
		}
		if t.CertFile == "" || t.KeyFile == "" || t.CACertFile == "" {
			return errors.New("config: radsec_tls requires ca_cert_file, cert_file and key_file")
		}
	default:
		return fmt.Errorf("config: unknown upstream transport %q", c.Upstream.Transport)
	}
	if c.UpstreamRetries < 0 || c.UpstreamRetries > 10 {
		return errors.New("config: upstream_retries must be between 0 and 10")
	}
	return nil
}

// PolicyFor resolves the effective policy for a NAS source address.
// Precedence, high to low:
//  1. longest-prefix match in the explicit nas_policies override list,
//  2. the policy embedded in the matching NASes entry (longest prefix),
//  3. the global default policy.
//
// The override list exists precisely so an operator can tighten one device
// without editing its secret-bearing NASes entry.
func (c *Config) PolicyFor(addr netip.Addr) Policy {
	if p, ok := longestPrefix(c.NASPolicies, addr); ok {
		return c.NASPolicies[p].Policy
	}
	if e, idx, ok := c.matchNAS(addr); ok && e.Policy != "" {
		_ = idx
		return e.Policy
	}
	return c.DefaultPolicy
}

func longestPrefix(list []NASPolicy, addr netip.Addr) (int, bool) {
	best, bestBits := -1, -1
	for i := range list {
		p := list[i].parsed
		if p.Contains(addr) && p.Bits() > bestBits {
			best, bestBits = i, p.Bits()
		}
	}
	return best, best >= 0
}

// NASFor returns the shared secret for a NAS source. ok is false when no
// entry matches and no default secret is configured — the caller must then
// drop the packet rather than guess a secret.
func (c *Config) NASFor(addr netip.Addr) (secret string, ok bool) {
	if e, _, matched := c.matchNAS(addr); matched {
		return e.SharedSecret, true
	}
	if c.DefaultNASSecret != "" {
		return c.DefaultNASSecret, true
	}
	return "", false
}

func (c *Config) matchNAS(addr netip.Addr) (NASEntry, int, bool) {
	best, bestIdx := -1, -1
	for i := range c.NASes {
		p := c.NASes[i].parsed
		if p.Contains(addr) && (best == -1 || p.Bits() > best) {
			best, bestIdx = p.Bits(), i
		}
	}
	if bestIdx < 0 {
		return NASEntry{}, 0, false
	}
	return c.NASes[bestIdx], bestIdx, true
}

// parsePrefix accepts both bare addresses and CIDR notation.
func parsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("not an IP address or CIDR: %w", err)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}
