// Package detect implements heuristic indicators of Blast-RADIUS-style
// collision attacks (CVE-2024-3596).
//
// None of these findings is proof of compromise on its own — Proxy-State is a
// legitimate RFC 2865 attribute, for example. They are indicators that become
// decisive in combination with the cryptographic checks: a packet whose
// Response Authenticator validates under MD5 yet trips these heuristics is the
// exact shape a chosen-prefix collision produces. The proxy's hard boundary
// remains Message-Authenticator; this package supplies the visibility needed
// to spot attacks against legacy devices that cannot send one.
package detect

import (
	"fmt"

	"radguard/internal/radius"
)

// Severity ranks indicator urgency.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

// Direction states which leg a packet was observed on.
type Direction string

const (
	DirDownstream Direction = "nas-to-proxy"
	DirUpstream   Direction = "proxy-to-server"
)

// Finding is one indicator attached to a packet.
type Finding struct {
	RuleID    string         `json:"rule_id"`
	Severity  Severity       `json:"severity"`
	Message   string         `json:"message"`
	Direction Direction      `json:"direction"`
	Code      radius.Code    `json:"code"`
	Detail    map[string]int `json:"detail,omitempty"`
}

// collisionSinkTypes are attributes whose value is an opaque blob that peers
// are expected to echo or ignore — exactly the "garbage suffix" a
// chosen-prefix collision needs to hide its 128+ octet of collision blocks.
var collisionSinkTypes = map[radius.AttributeType]string{
	radius.AttrProxyState:     "Proxy-State",
	radius.AttrVendorSpecific: "Vendor-Specific",
	radius.AttrState:          "State",
}

// blobWarnThreshold is roughly the size at which a single opaque attribute
// becomes notable: MD5 chosen-prefix collisions need on the order of a hundred
// octets of freedom per colliding message.
const blobWarnThreshold = 64

// blobCriticalThreshold matches the practical collision-suffix sizes reported
// in public Blast-RADIUS tooling (tens of blocks of 16 octets).
const blobCriticalThreshold = 200

// Inspect applies all heuristics to one parsed packet.
func Inspect(p *radius.Packet, dir Direction) []Finding {
	var out []Finding

	proxyStates := p.All(radius.AttrProxyState)
	if len(proxyStates) > 1 {
		out = append(out, Finding{
			RuleID:    "BR-001",
			Severity:  SeverityCritical,
			Message:   "multiple Proxy-State attributes; proxy chains add one per hop, two or more on a single LAN leg is a collision-sink indicator",
			Direction: dir,
			Code:      p.Code,
			Detail:    map[string]int{"count": len(proxyStates)},
		})
	}
	for i, v := range proxyStates {
		if len(v) >= blobCriticalThreshold {
			out = append(out, Finding{
				RuleID:    "BR-002",
				Severity:  SeverityCritical,
				Message:   fmt.Sprintf("oversized Proxy-State (#%d, %d octets); collision suffix sized", i+1, len(v)),
				Direction: dir,
				Code:      p.Code,
				Detail:    map[string]int{"index": i, "length": len(v)},
			})
		} else if len(v) >= blobWarnThreshold {
			out = append(out, Finding{
				RuleID:    "BR-002",
				Severity:  SeverityWarning,
				Message:   fmt.Sprintf("unusually large Proxy-State (#%d, %d octets)", i+1, len(v)),
				Direction: dir,
				Code:      p.Code,
				Detail:    map[string]int{"index": i, "length": len(v)},
			})
		}
	}

	for t, name := range collisionSinkTypes {
		for i, a := range p.All(t) {
			if t == radius.AttrProxyState {
				continue // already handled with its own thresholds
			}
			if len(a) >= blobCriticalThreshold {
				out = append(out, Finding{
					RuleID:    "BR-003",
					Severity:  SeverityWarning,
					Message:   fmt.Sprintf("oversized opaque %s attribute (instance #%d, %d octets), potential collision sink", name, i+1, len(a)),
					Direction: dir,
					Code:      p.Code,
					Detail:    map[string]int{"length": len(a), "type": int(t)},
				})
			}
		}
	}

	// Responses from an upstream RADIUS server normally carry no Proxy-State
	// unless a real proxy chain exists. One appearing in a server-side response
	// on a direct UDP leg means either misconfiguration or a forged packet
	// carrying its collision material back toward the NAS.
	if dir == DirUpstream && isResponseCode(p.Code) && p.Has(radius.AttrProxyState) {
		out = append(out, Finding{
			RuleID:    "BR-004",
			Severity:  SeverityWarning,
			Message:   "Proxy-State present in server response on a leg with no configured proxy chain",
			Direction: dir,
			Code:      p.Code,
		})
	}

	if p.Has(radius.AttrEAPMessage) && !p.Has(radius.AttrMessageAuthenticator) {
		// RFC 3579 §3.2 makes MA mandatory whenever EAP is used. Its absence
		// means either a badly broken NAS or an attacker who stripped it.
		out = append(out, Finding{
			RuleID:    "BR-005",
			Severity:  SeverityCritical,
			Message:   "EAP-Message without mandatory Message-Authenticator (RFC 3579 §3.2)",
			Direction: dir,
			Code:      p.Code,
		})
	}

	// The attack appends arbitrary TLVs; flag high total attribute count on
	// otherwise small packets as a cheap entropy signal. Real enterprise
	// requests rarely exceed ~40 attributes.
	if n := len(p.Attributes); n >= 50 {
		out = append(out, Finding{
			RuleID:    "BR-006",
			Severity:  SeverityInfo,
			Message:   fmt.Sprintf("high attribute count (%d); review for appended collision material", n),
			Direction: dir,
			Code:      p.Code,
			Detail:    map[string]int{"count": n},
		})
	}

	return out
}

func isResponseCode(c radius.Code) bool {
	switch c {
	case radius.AccessAccept, radius.AccessReject,
		radius.AccessChallenge, radius.AccountingResponse:
		return true
	}
	return false
}

// HasCritical reports whether any finding is critical.
func HasCritical(fs []Finding) bool {
	for _, f := range fs {
		if f.Severity == SeverityCritical {
			return true
		}
	}
	return false
}
