// Package detect contains IDS-style checks for BlastRADIUS collision artifacts.
//
// The checks are intentionally explainable. High entropy or multiple large
// Proxy-State attributes are weak signals because legitimate opaque tokens can
// look similar; an unechoed Proxy-State or failed cryptographic check is strong.
package detect

import (
	"math"

	"radiusguard/internal/radius"
)

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

type Finding struct {
	Rule     string         `json:"rule"`
	Severity Severity       `json:"severity"`
	Message  string         `json:"message"`
	Details  map[string]any `json:"details,omitempty"`
}

func f(rule string, severity Severity, msg string, details map[string]any) Finding {
	return Finding{Rule: rule, Severity: severity, Message: msg, Details: details}
}

// InspectRequest applies packet-only IDS rules to an Access-Request.
// trustedProxy should be true only when the downstream device is known to be a
// RADIUS proxy rather than a normal NAS/switch.
func InspectRequest(p *radius.Packet, trustedProxy bool, proxyStateThreshold int) []Finding {
	if p == nil {
		return nil
	}
	var out []Finding

	if p.Code == radius.CodeAccessRequest {
		switch maCount := p.Count(radius.AttrMessageAuthenticator); {
		case maCount == 0:
			out = append(out, f("ma.request_missing", SeverityWarning, "Access-Request has no Message-Authenticator", nil))
		case maCount > 1:
			out = append(out, f("ma.duplicate", SeverityHigh, "packet contains multiple Message-Authenticator attributes", map[string]any{"count": maCount}))
		}
	}

	states := p.Get(radius.AttrProxyState)
	if len(states) > 0 {
		total := 0
		for _, s := range states {
			total += len(s)
		}
		severity := SeverityHigh
		msg := "NAS request contains Proxy-State; likely inserted BlastRADIUS collision padding"
		if trustedProxy {
			severity = SeverityInfo
			msg = "trusted downstream proxy included Proxy-State"
		}
		out = append(out, f("proxy_state.in_request", severity, msg, map[string]any{
			"count": len(states),
			"bytes": total,
		}))

		if len(states) > 1 {
			out = append(out, f("proxy_state.multiple", SeverityInfo, "request splits opaque data across multiple Proxy-State attributes", map[string]any{"count": len(states)}))
		}
		if proxyStateThreshold > 0 && total >= proxyStateThreshold {
			out = append(out, f("proxy_state.large_total", SeverityWarning, "total Proxy-State length is unusually large and can carry collision gibberish", map[string]any{
				"bytes":     total,
				"threshold": proxyStateThreshold,
			}))
		}
		if total >= 32 {
			ent := combinedEntropy(states)
			if ent >= 7.2 {
				out = append(out, f("proxy_state.high_entropy", SeverityWarning, "Proxy-State data has collision-block-like high entropy", map[string]any{
					"entropy": math.Round(ent*1000) / 1000,
				}))
			}
		}
	}

	return out
}

// InspectResponse applies response IDS rules from the BlastRADIUS draft.
func InspectResponse(p *radius.Packet) []Finding {
	if p == nil || !radius.IsAccessPacket(p.Code) || p.Code == radius.CodeAccessRequest {
		return nil
	}
	var out []Finding

	maIndexes := make([]int, 0, 1)
	for i, a := range p.Attributes {
		if a.Type == radius.AttrMessageAuthenticator {
			maIndexes = append(maIndexes, i)
		}
	}
	switch len(maIndexes) {
	case 0:
		out = append(out, f("ma.response_missing", SeverityHigh, "access response has no Message-Authenticator", map[string]any{"code": p.Code}))
	default:
		if len(maIndexes) > 1 {
			out = append(out, f("ma.duplicate", SeverityHigh, "response contains multiple Message-Authenticator attributes", map[string]any{"count": len(maIndexes)}))
		}
		if maIndexes[0] != 0 {
			out = append(out, f("ma.not_first", SeverityWarning, "Message-Authenticator is not the first attribute in access response", map[string]any{"attribute_index": maIndexes[0]}))
		}
	}

	if n := p.Count(radius.AttrProxyState); n > 0 {
		out = append(out, f("proxy_state.in_response_to_nas", SeverityHigh, "access response contains Proxy-State toward a NAS; likely collision forgery artifact", map[string]any{"count": n}))
	}
	return out
}

// CompareProxyState verifies that Proxy-State values sent upstream are echoed
// unchanged and that no additional Proxy-State was inserted in the response.
func CompareProxyState(sent, received [][]byte) []Finding {
	var out []Finding
	if len(received) > len(sent) {
		out = append(out, f("proxy_state.inserted_response", SeverityCritical, "response contains Proxy-State attributes that the proxy did not forward", map[string]any{
			"sent":     len(sent),
			"received": len(received),
			"extra":    len(received) - len(sent),
		}))
	}

	n := len(sent)
	if len(received) < n {
		n = len(received)
	}
	for i := 0; i < n; i++ {
		if !equalBytes(sent[i], received[i]) {
			out = append(out, f("proxy_state.echo_changed", SeverityCritical, "response Proxy-State does not exactly match forwarded request", map[string]any{"index": i}))
			break
		}
	}
	if len(received) < len(sent) {
		out = append(out, f("proxy_state.echo_missing", SeverityHigh, "server did not echo all Proxy-State attributes", map[string]any{
			"sent":     len(sent),
			"received": len(received),
		}))
	}
	return out
}

// InvalidAuthenticator is a convenience constructor for audit records.
func InvalidAuthenticator(kind string, details map[string]any) Finding {
	rule := "authenticator." + kind + "_invalid"
	if details == nil {
		details = map[string]any{}
	}
	return f(rule, SeverityCritical, "RADIUS cryptographic authenticator verification failed", details)
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func combinedEntropy(parts [][]byte) float64 {
	total := 0
	counts := [256]int{}
	for _, part := range parts {
		total += len(part)
		for _, b := range part {
			counts[b]++
		}
	}
	if total == 0 {
		return 0
	}
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(total)
		h -= p * math.Log2(p)
	}
	return h
}

// MaxSeverity returns the most severe finding.
func MaxSeverity(findings []Finding) Severity {
	rank := map[Severity]int{SeverityInfo: 1, SeverityWarning: 2, SeverityHigh: 3, SeverityCritical: 4}
	max := SeverityInfo
	best := 0
	for _, x := range findings {
		if rank[x.Severity] > best {
			best = rank[x.Severity]
			max = x.Severity
		}
	}
	return max
}
