package radius

// AttributeType is the one-octet RADIUS attribute type number.
type AttributeType uint8

// Standard attribute type numbers used by the proxy (RFC 2865/2866/2869, RFC 6929).
// Unknown attributes are preserved verbatim as raw AVP entries, so only the
// values the proxy has to inspect or generate are named here.
const (
	AttrUserName             AttributeType = 1
	AttrUserPassword         AttributeType = 2
	AttrCHAPPassword         AttributeType = 3
	AttrNASIPAddress         AttributeType = 4
	AttrNASPort              AttributeType = 5
	AttrServiceType          AttributeType = 6
	AttrFramedProtocol       AttributeType = 7
	AttrFramedIPAddress      AttributeType = 8
	AttrState                AttributeType = 24
	AttrVendorSpecific       AttributeType = 26 // VSA: preserved opaquely
	AttrCalledStationID      AttributeType = 30
	AttrCallingStationID     AttributeType = 31
	AttrNASIdentifier        AttributeType = 32
	AttrProxyState           AttributeType = 33 // collision sink for Blast-RADIUS
	AttrAcctStatusType       AttributeType = 40
	AttrAcctInputOctets      AttributeType = 42
	AttrAcctOutputOctets     AttributeType = 43
	AttrAcctSessionID        AttributeType = 44
	AttrAcctInputGigawords   AttributeType = 52
	AttrAcctOutputGigawords  AttributeType = 53
	AttrEAPMessage           AttributeType = 79
	AttrMessageAuthenticator AttributeType = 80 // HMAC-MD5 over the whole packet
	AttrNASPortType          AttributeType = 61
)

// RFC 6929 extended attribute space. They carry inner TLVs; the proxy never
// needs to interpret them and forwards the outer AVP unchanged.
const (
	AttrExtendedType1     AttributeType = 241 // 1-byte inner type
	AttrExtendedType2     AttributeType = 242 // 2-byte inner type
	AttrLongExtendedType1 AttributeType = 243
	AttrLongExtendedType2 AttributeType = 244
)

// Attribute is one type-length-value triplet as carried on the wire.
// Value excludes the type and length octets.
type Attribute struct {
	Type  AttributeType
	Value []byte
}

// IsExtended reports whether the attribute belongs to the RFC 6929 extended
// space; the proxy treats these as opaque blobs.
func (a Attribute) IsExtended() bool {
	switch a.Type {
	case AttrExtendedType1, AttrExtendedType2, AttrLongExtendedType1, AttrLongExtendedType2:
		return true
	}
	return false
}
