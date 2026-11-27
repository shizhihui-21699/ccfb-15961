package detect

import (
	"testing"

	"radguard/internal/radius"
)

func packet(code radius.Code, attrs ...radius.Attribute) *radius.Packet {
	return &radius.Packet{Code: code, Identifier: 1, Attributes: attrs}
}

func TestDoubleProxyStateIsCritical(t *testing.T) {
	p := packet(radius.AccessAccept,
		radius.Attribute{Type: radius.AttrProxyState, Value: make([]byte, 16)},
		radius.Attribute{Type: radius.AttrProxyState, Value: make([]byte, 16)},
	)
	fs := Inspect(p, DirUpstream)
	if !HasCritical(fs) {
		t.Fatalf("expected critical finding, got %+v", fs)
	}
}

func TestOversizedProxyStateSized(t *testing.T) {
	blob := make([]byte, blobCriticalThreshold+10)
	p := packet(radius.AccessRequest,
		radius.Attribute{Type: radius.AttrProxyState, Value: blob},
	)
	fs := Inspect(p, DirDownstream)
	if !HasCritical(fs) {
		t.Fatalf("expected critical oversized-blob finding, got %+v", fs)
	}
}

func TestEAPWithoutMAIsCritical(t *testing.T) {
	p := packet(radius.AccessRequest,
		radius.Attribute{Type: radius.AttrEAPMessage, Value: []byte{1, 2, 3}},
	)
	fs := Inspect(p, DirDownstream)
	found := false
	for _, f := range fs {
		if f.RuleID == "BR-005" && f.Severity == SeverityCritical {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected BR-005 critical, got %+v", fs)
	}
}

func TestCleanPacketHasNoCritical(t *testing.T) {
	p := packet(radius.AccessRequest,
		radius.Attribute{Type: radius.AttrUserName, Value: []byte("alice")},
		radius.Attribute{Type: radius.AttrNASIdentifier, Value: []byte("sw1")},
		radius.Attribute{Type: radius.AttrMessageAuthenticator, Value: make([]byte, 16)},
	)
	for _, f := range Inspect(p, DirDownstream) {
		if f.Severity == SeverityCritical {
			t.Fatalf("unexpected critical finding on clean packet: %+v", f)
		}
	}
}

func TestProxyStateInUpstreamResponseFlagged(t *testing.T) {
	p := packet(radius.AccessAccept,
		radius.Attribute{Type: radius.AttrProxyState, Value: []byte{1, 2, 3}},
	)
	var hit bool
	for _, f := range Inspect(p, DirUpstream) {
		if f.RuleID == "BR-004" {
			hit = true
		}
	}
	if !hit {
		t.Fatal("expected BR-004 for Proxy-State in server response")
	}
}
