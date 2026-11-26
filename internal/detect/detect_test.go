package detect

import (
	"testing"

	"radiusguard/internal/radius"
)

func TestCompareProxyStateDetectsInsertedAndChangedValues(t *testing.T) {
	sent := [][]byte{[]byte("echo-me")}
	inserted := CompareProxyState(sent, [][]byte{[]byte("echo-me"), []byte("collision-gibberish")})
	if !hasRule(inserted, "proxy_state.inserted_response") {
		t.Fatalf("expected insertion finding, got %#v", inserted)
	}

	changed := CompareProxyState(sent, [][]byte{[]byte("tampered")})
	if !hasRule(changed, "proxy_state.echo_changed") {
		t.Fatalf("expected changed echo finding, got %#v", changed)
	}

	ok := CompareProxyState(sent, [][]byte{[]byte("echo-me")})
	if len(ok) != 0 {
		t.Fatalf("unexpected findings: %#v", ok)
	}
}

func TestRequestIDSRules(t *testing.T) {
	p := &radius.Packet{Code: radius.CodeAccessRequest}
	findings := InspectRequest(p, false, 96)
	if !hasRule(findings, "ma.request_missing") {
		t.Fatalf("missing MA not reported: %#v", findings)
	}
	if hasRule(findings, "proxy_state.in_request") {
		t.Fatal("unexpected Proxy-State finding")
	}

	p.Attributes = append(p.Attributes,
		radius.Attr{Type: radius.AttrProxyState, Value: make([]byte, 128)},
		radius.Attr{Type: radius.AttrProxyState, Value: []byte("two")},
	)
	findings = InspectRequest(p, false, 96)
	for _, rule := range []string{"proxy_state.in_request", "proxy_state.multiple", "proxy_state.large_total"} {
		if !hasRule(findings, rule) {
			t.Fatalf("expected rule %s in %#v", rule, findings)
		}
	}
}

func hasRule(fs []Finding, rule string) bool {
	for _, f := range fs {
		if f.Rule == rule {
			return true
		}
	}
	return false
}
