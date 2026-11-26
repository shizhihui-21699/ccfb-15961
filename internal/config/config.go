// Package config loads radius-guard JSON configuration and resolves secrets
// from environment variables instead of requiring secrets in the file.
package config

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"radiusguard/internal/policy"
	"radiusguard/internal/session"
)

type Config struct {
	ListenUDP string `json:"listen_udp"`
	ListenTCP string `json:"listen_tcp,omitempty"`
	ListenTLS string `json:"listen_tls,omitempty"`

	UpstreamTransport string `json:"upstream_transport"` // udp or tls
	UpstreamUDP       string `json:"upstream_udp"`
	UpstreamTLS       string `json:"upstream_tls"`
	UpstreamSecret    string `json:"upstream_secret,omitempty"`
	UpstreamSecretEnv string `json:"upstream_secret_env,omitempty"`

	AdminAddr string `json:"admin_addr,omitempty"`
	LogLevel  string `json:"log_level,omitempty"`

	AllowProxyStateMismatch bool `json:"allow_proxy_state_mismatch,omitempty"`

	PendingTTL      duration `json:"pending_ttl,omitempty"`
	ReplayTTL       duration `json:"replay_ttl,omitempty"`
	CleanupInterval duration `json:"cleanup_interval,omitempty"`

	TLS     TLSConfig      `json:"tls,omitempty"`
	Clients []ClientConfig `json:"clients"`
}

type TLSConfig struct {
	CertFile       string `json:"cert_file,omitempty"`
	KeyFile        string `json:"key_file,omitempty"`
	ClientCAFile   string `json:"client_ca_file,omitempty"`
	UpstreamCAFile string `json:"upstream_ca_file,omitempty"`
	UpstreamCert   string `json:"upstream_cert_file,omitempty"`
	UpstreamKey    string `json:"upstream_key_file,omitempty"`
	ServerName     string `json:"server_name,omitempty"`
}

type ClientConfig struct {
	Name               string `json:"name"`
	CIDR               string `json:"cidr"`
	Secret             string `json:"secret,omitempty"`
	SecretEnv          string `json:"secret_env,omitempty"`
	Stage              string `json:"stage"`
	ProxyState         string `json:"proxy_state"`
	TrustedProxy       bool   `json:"trusted_proxy,omitempty"`
	EmitResponseMA     *bool  `json:"emit_response_ma,omitempty"`
	RequireUpstreamMA  *bool  `json:"require_upstream_ma,omitempty"`
	LimitProxyState    *bool  `json:"limit_proxy_state,omitempty"`
	MaxProxyStateTotal int    `json:"max_proxy_state_total,omitempty"`
}

// duration is a time.Duration that unmarshals from Go duration strings.
type duration time.Duration

func (d *duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if s == "" {
		*d = 0
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = duration(v)
	return nil
}

func (d duration) Std() time.Duration { return time.Duration(d) }

func LoadFile(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("config parse: %w", err)
	}
	if err := c.applyDefaultsAndValidate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) applyDefaultsAndValidate() error {
	if c.ListenUDP == "" && c.ListenTLS == "" && c.ListenTCP == "" {
		c.ListenUDP = ":1812"
	}
	if c.UpstreamTransport == "" {
		if c.UpstreamTLS != "" {
			c.UpstreamTransport = "tls"
		} else {
			c.UpstreamTransport = "udp"
		}
	}
	if c.UpstreamTransport != "udp" && c.UpstreamTransport != "tls" {
		return fmt.Errorf("upstream_transport must be udp or tls, got %q", c.UpstreamTransport)
	}
	if c.UpstreamUDP == "" && c.UpstreamTransport == "udp" {
		c.UpstreamUDP = "127.0.0.1:18120"
	}
	if c.UpstreamTLS == "" && c.UpstreamTransport == "tls" {
		return errors.New("upstream_tls is required for tls transport")
	}
	if c.UpstreamSecret == "" {
		if c.UpstreamSecretEnv == "" {
			return errors.New("upstream_secret or upstream_secret_env is required")
		}
		c.UpstreamSecret = os.Getenv(c.UpstreamSecretEnv)
		if c.UpstreamSecret == "" {
			return fmt.Errorf("environment variable %s is empty", c.UpstreamSecretEnv)
		}
	}
	if len(c.Clients) == 0 {
		return errors.New("at least one client is required")
	}
	if c.PendingTTL == 0 {
		c.PendingTTL = duration(60 * time.Second)
	}
	if c.PendingTTL < 0 {
		return errors.New("pending_ttl must be positive")
	}
	if c.ReplayTTL == 0 {
		c.ReplayTTL = duration(30 * time.Second)
	}
	if c.ReplayTTL < 0 {
		return errors.New("replay_ttl must be positive")
	}
	if c.CleanupInterval == 0 {
		c.CleanupInterval = duration(15 * time.Second)
	}
	if c.CleanupInterval < 0 {
		return errors.New("cleanup_interval must be positive")
	}
	for i := range c.Clients {
		cc := &c.Clients[i]
		if cc.Name == "" {
			return fmt.Errorf("clients[%d]: name is required", i)
		}
		if cc.CIDR == "" {
			return fmt.Errorf("client %s: cidr is required", cc.Name)
		}
		if cc.Secret == "" {
			if cc.SecretEnv == "" {
				return fmt.Errorf("client %s: secret or secret_env is required", cc.Name)
			}
			cc.Secret = os.Getenv(cc.SecretEnv)
			if cc.Secret == "" {
				return fmt.Errorf("client %s: environment variable %s is empty", cc.Name, cc.SecretEnv)
			}
		}
		if cc.Stage == "" {
			cc.Stage = string(policy.StageAudit)
		}
		if _, err := policy.ParseStage(cc.Stage); err != nil {
			return fmt.Errorf("client %s: %w", cc.Name, err)
		}
		if cc.ProxyState == "" {
			cc.ProxyState = string(policy.ProxyStateInspect)
		}
		if _, err := policy.ParseProxyStateMode(cc.ProxyState); err != nil {
			return fmt.Errorf("client %s: %w", cc.Name, err)
		}
	}
	return nil
}

// PolicyStore builds the per-device policy table.
func (c *Config) PolicyStore() (*policy.Store, error) {
	clients := make([]*policy.Client, 0, len(c.Clients))
	for _, cc := range c.Clients {
		network, err := parseNetworkOrIP(cc.CIDR)
		if err != nil {
			return nil, fmt.Errorf("client %s: %w", cc.Name, err)
		}
		stage, _ := policy.ParseStage(cc.Stage)
		psMode, _ := policy.ParseProxyStateMode(cc.ProxyState)
		emit := true
		if cc.EmitResponseMA != nil {
			emit = *cc.EmitResponseMA
		}
		reqUpMA := true
		if cc.RequireUpstreamMA != nil {
			reqUpMA = *cc.RequireUpstreamMA
		}
		limitPS := true
		if cc.LimitProxyState != nil {
			limitPS = *cc.LimitProxyState
		}
		clients = append(clients, &policy.Client{
			Name:               cc.Name,
			CIDR:               network,
			Secret:             []byte(cc.Secret),
			Stage:              stage,
			InjectUpstreamMA:   true,
			EmitResponseMA:     emit,
			RequireUpstreamMA:  reqUpMA,
			ProxyState:         psMode,
			LimitProxyState:    limitPS,
			TrustedProxy:       cc.TrustedProxy,
			MaxProxyStateTotal: cc.MaxProxyStateTotal,
		})
	}
	return policy.NewStore(clients...)
}

func parseNetworkOrIP(s string) (*net.IPNet, error) {
	if _, n, err := net.ParseCIDR(s); err == nil {
		return n, nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP/CIDR %q", s)
	}
	if ip.To4() != nil {
		return &net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)}, nil
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, nil
}

func Bool(v bool) *bool { return &v }

// ServerTLSConfig builds the RadSec listener TLS configuration.
func (c *Config) ServerTLSConfig() (*tls.Config, error) {
	if c.TLS.CertFile == "" || c.TLS.KeyFile == "" {
		return nil, errors.New("tls.cert_file and tls.key_file are required for listen_tls")
	}
	cert, err := tls.LoadX509KeyPair(c.TLS.CertFile, c.TLS.KeyFile)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	if c.TLS.ClientCAFile != "" {
		pem, err := os.ReadFile(c.TLS.ClientCAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("tls.client_ca_file contains no certificates")
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tlsCfg, nil
}

// UpstreamTLSConfig builds the RadSec client configuration.
func (c *Config) UpstreamTLSConfig() (*tls.Config, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if c.TLS.UpstreamCAFile != "" {
		pem, err := os.ReadFile(c.TLS.UpstreamCAFile)
		if err != nil {
			return nil, err
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("tls.upstream_ca_file contains no certificates")
		}
	}
	tlsCfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: c.TLS.ServerName}
	if c.TLS.UpstreamCert != "" || c.TLS.UpstreamKey != "" {
		cert, err := tls.LoadX509KeyPair(c.TLS.UpstreamCert, c.TLS.UpstreamKey)
		if err != nil {
			return nil, err
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return tlsCfg, nil
}

func (c *Config) SessionConfig() session.Config {
	return session.Config{PendingTTL: c.PendingTTL.Std(), ReplayTTL: c.ReplayTTL.Std()}
}
