package tls

import (
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/pagpeter/trackme/pkg/types"
)

// decodeRelativeOID decodes the contents octets of a DER relative object
// identifier (X.690 Section 8.20) into dotted decimal notation. Each
// component is a big-endian base-128 integer whose non-final bytes have the
// top bit set. Returns false if the encoding is empty, truncated mid
// component, non-minimal (a component starting with 0x80), or has a
// component that doesn't fit in 64 bits.
func decodeRelativeOID(raw []byte) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var components []string
	var v uint64
	inComponent := false
	for _, b := range raw {
		if !inComponent && b == 0x80 {
			return "", false // leading padding byte: not minimally encoded
		}
		if v > (1<<57)-1 {
			return "", false // shifting by 7 more bits would overflow 64 bits
		}
		inComponent = true
		v = v<<7 | uint64(b&0x7f)
		if b&0x80 == 0 {
			components = append(components, strconv.FormatUint(v, 10))
			v = 0
			inComponent = false
		}
	}
	if inComponent {
		return "", false // last component ends mid-encoding
	}
	return strings.Join(components, "."), true
}

// ParseTrustAnchors decodes the value of a ClientHello trust_anchors extension
// (ext id 51764 / 0xca34, draft-ietf-tls-trust-anchor-ids Section 4) into the
// individual trust anchor IDs the client advertises support for. d is the
// extension data as a hex string, holding a RequestedTrustAnchorList: a 2-byte
// length prefix followed by 1-byte-length-prefixed ids. The list is unordered
// and may legitimately be empty.
func ParseTrustAnchors(d string) []types.TrustAnchorID {
	anchors := []types.TrustAnchorID{}
	if len(d) < 4 {
		return anchors
	}
	end := 4 + hexToInt(d[0:4])*2
	if end > len(d) {
		end = len(d)
	}
	pos := 4
	for pos+2 <= end {
		idLength := hexToInt(d[pos:pos+2]) * 2
		pos += 2
		// TrustAnchorID is <1..2^8-1>, so a zero length is malformed.
		if idLength == 0 || pos+idLength > end {
			break
		}
		raw, err := hex.DecodeString(d[pos : pos+idLength])
		pos += idLength
		if err != nil {
			continue
		}

		anchor := types.TrustAnchorID{Data: base64.StdEncoding.EncodeToString(raw)}
		if relative, ok := decodeRelativeOID(raw); ok {
			anchor.ID = relative
		} else {
			anchor.Malformed = true
		}
		anchors = append(anchors, anchor)
	}
	return anchors
}
