// Package radius implements a security-oriented RADIUS codec.
//
// It deliberately depends only on the Go standard library: the proxy sits on
// the authentication path of an entire network, so the audit surface should
// stay small and the binary reproducible offline.
//
// References:
//   - RFC 2865: RADIUS (base protocol, Response Authenticator, User-Password)
//   - RFC 2866: RADIUS Accounting (Accounting-Request authenticator)
//   - RFC 2869 / RFC 3579: Message-Authenticator (HMAC-MD5) and EAP usage
//   - RFC 6929: extended attribute types 241-244 (preserved opaquely)
//   - RFC 6614: RADIUS over TLS / TCP (RadSec), handled in package proxy
package radius

// Code is the one-octet RADIUS packet code.
type Code uint8

const (
	AccessRequest      Code = 1
	AccessAccept       Code = 2
	AccessReject       Code = 3
	AccountingRequest  Code = 4
	AccountingResponse Code = 5
	AccessChallenge    Code = 11
	StatusServer       Code = 12
	StatusClient       Code = 13
)

// String returns the RFC name of a packet code.
func (c Code) String() string {
	switch c {
	case AccessRequest:
		return "Access-Request"
	case AccessAccept:
		return "Access-Accept"
	case AccessReject:
		return "Access-Reject"
	case AccountingRequest:
		return "Accounting-Request"
	case AccountingResponse:
		return "Accounting-Response"
	case AccessChallenge:
		return "Access-Challenge"
	case StatusServer:
		return "Status-Server"
	case StatusClient:
		return "Status-Client"
	default:
		return "Unknown-Code"
	}
}

// MaxPacketSize is the largest legal RADIUS datagram (RFC 2865 section 3).
const MaxPacketSize = 4096

// HeaderSize is the fixed RADIUS header size: code, identifier, length, auth.
const HeaderSize = 20
