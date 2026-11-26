// Package policy contains per-device gradual enforcement policy.
package policy

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
)

// Stage is the per-device rollout stage. The order represents increasing
// strictness, but operators move devices explicitly so RADIUS service is not
// cut over globally.
type Stage string

const (
	// StageOff disables enforcement for a device. It is useful for exceptions.
	StageOff Stage = "off"
	// StageAudit accepts legacy packets, records readiness/collision findings,
	// and lets the proxy add a Message-Authenticator on the upstream leg.
	StageAudit Stage = "audit"
	// StageRequireMA requires a valid client Message-Authenticator on UDP/TCP.
	StageRequireMA Stage = "require-ma"
	// StageTLS requires the device to use RadSec/RADIUS-over-TLS. MA is optional
	// inside TLS by RFC guidance but is validated if present.
	StageTLS Stage = "tls"
)

func ParseStage(s string) (Stage, error) {
	switch Stage(strings.ToLower(strings.TrimSpace(s))) {
	case "", StageAudit:
		return StageAudit, nil
	case StageOff:
		return StageOff, nil
	case StageRequireMA:
		return StageRequireMA, nil
	case StageTLS:
		return StageTLS, nil
	default:
		return "", fmt.Errorf("policy: unknown stage %q", s)
	}
}

// ProxyStateMode controls first-hop Proxy-State handling. A normal NAS has no
// reason to originate Proxy-State; BlastRADIUS inserts it after the NAS.
type ProxyStateMode string

const (
	// ProxyStateInspect preserves attributes but records IDS findings.
	ProxyStateInspect ProxyStateMode = "inspect"
	// ProxyStateStrip removes Proxy-State from a downstream NAS request before
	// forwarding. This is safe for a first-hop NAS and removes collision padding.
	ProxyStateStrip ProxyStateMode = "strip"
	// ProxyStateReject drops risky Proxy-State requests according to policy.
	ProxyStateReject ProxyStateMode = "reject"
)

func ParseProxyStateMode(s string) (ProxyStateMode, error) {
	switch ProxyStateMode(strings.ToLower(strings.TrimSpace(s))) {
	case "", ProxyStateInspect:
		return ProxyStateInspect, nil
	case ProxyStateStrip:
		return ProxyStateStrip, nil
	case ProxyStateReject:
		return ProxyStateReject, nil
	default:
		return "", fmt.Errorf("policy: unknown proxy_state mode %q", s)
	}
}

// Client is a resolved per-device or per-subnet policy.
type Client struct {
	Name string
	CIDR *net.IPNet

	// Secret is the RADIUS secret shared with the downstream device.
	Secret []byte

	Stage Stage

	// InjectUpstreamMA causes the proxy to sign the upstream request even when
	// the legacy device did not send a usable MA.
	InjectUpstreamMA bool

	// EmitResponseMA signs responses sent back to the device.
	EmitResponseMA bool

	// RequireUpstreamMA drops access responses from the auth server if they
	// lack a valid MA. Servers that are not upgraded can set this false during
	// a server-side audit window.
	RequireUpstreamMA bool

	ProxyState ProxyStateMode

	// LimitProxyState implements the "limit Proxy-State" mitigation: when the
	// request has Proxy-State but no valid MA, apply ProxyState action.
	LimitProxyState bool

	// TrustedProxy indicates that the downstream address is itself a RADIUS
	// proxy and may legitimately originate Proxy-State. Normal switches are NAS.
	TrustedProxy bool

	// MaxProxyStateTotal is a collision heuristic threshold. Zero uses default.
	MaxProxyStateTotal int
}

func (c Client) RequireRequestMA(transport string) bool {
	if c.Stage == StageOff {
		return false
	}
	if c.Stage == StageRequireMA {
		return true
	}
	// Inside TLS, standards say MA serves no security purpose and may be absent.
	if c.Stage == StageTLS && transport != "tls" {
		return true
	}
	return false
}

func (c Client) RequireTLS() bool {
	return c.Stage == StageTLS
}

func (c Client) EnforcementOn() bool {
	return c.Stage != StageOff && c.Stage != StageAudit
}

func (c Client) ProxyStateByteThreshold() int {
	if c.MaxProxyStateTotal > 0 {
		return c.MaxProxyStateTotal
	}
	return 96
}

// Store is an immutable-ish concurrency-safe client policy table.
type Store struct {
	mu      sync.RWMutex
	clients []*Client
	byIP    map[string]*Client
}

func NewStore(clients ...*Client) (*Store, error) {
	s := &Store{byIP: make(map[string]*Client)}
	if err := s.Replace(clients); err != nil {
		return nil, err
	}
	return s, nil
}

func mustCIDR(c string) *net.IPNet {
	_, n, err := net.ParseCIDR(c)
	if err != nil {
		panic(err)
	}
	return n
}

// Replace atomically validates and installs a new policy set.
func (s *Store) Replace(clients []*Client) error {
	if s == nil {
		return fmt.Errorf("policy: nil store")
	}
	normalized := make([]*Client, 0, len(clients))
	seen := make(map[string]string)
	for _, c := range clients {
		if c == nil || c.CIDR == nil {
			return fmt.Errorf("policy: client and CIDR are required")
		}
		if len(c.Secret) == 0 {
			return fmt.Errorf("policy: client %s has no secret", c.Name)
		}
		if c.Stage == "" {
			c.Stage = StageAudit
		}
		if _, err := ParseStage(string(c.Stage)); err != nil {
			return err
		}
		if c.ProxyState == "" {
			c.ProxyState = ProxyStateInspect
		}
		if _, err := ParseProxyStateMode(string(c.ProxyState)); err != nil {
			return err
		}
		key := c.CIDR.String()
		if prior, ok := seen[key]; ok {
			return fmt.Errorf("policy: duplicate CIDR %s in %s and %s", key, prior, c.Name)
		}
		seen[key] = c.Name
		if c.MaxProxyStateTotal < 0 {
			return fmt.Errorf("policy: client %s has negative proxy-state threshold", c.Name)
		}
		normalized = append(normalized, c)
	}

	// Longest prefix first. For equal mask size, stable name order.
	sort.SliceStable(normalized, func(i, j int) bool {
		onesI, _ := normalized[i].CIDR.Mask.Size()
		onesJ, _ := normalized[j].CIDR.Mask.Size()
		if onesI != onesJ {
			return onesI > onesJ
		}
		return normalized[i].Name < normalized[j].Name
	})

	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients = normalized
	s.byIP = make(map[string]*Client)
	return nil
}

// Lookup finds the longest prefix policy for an IP address.
func (s *Store) Lookup(ip net.IP) (*Client, bool) {
	if s == nil || ip == nil {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, c := range s.clients {
		if c.CIDR.Contains(ip) {
			return c, true
		}
	}
	return nil, false
}

// LookupAddr accepts host:port and uses only the host portion.
func (s *Store) LookupAddr(addr string) (*Client, net.IP, bool) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, nil, false
	}
	c, ok := s.Lookup(ip)
	return c, ip, ok
}

func (s *Store) Snapshot() []*Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Client, len(s.clients))
	copy(out, s.clients)
	return out
}

// TestClient is a small constructor used by tests and examples.
func TestClient(name, cidr, secret string, stage Stage) *Client {
	return &Client{
		Name:              name,
		CIDR:              mustCIDR(cidr),
		Secret:            []byte(secret),
		Stage:             stage,
		InjectUpstreamMA:  true,
		EmitResponseMA:    true,
		RequireUpstreamMA: true,
		ProxyState:        ProxyStateInspect,
		LimitProxyState:   true,
	}
}
