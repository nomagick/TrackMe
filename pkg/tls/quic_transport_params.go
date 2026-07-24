package tls

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/pagpeter/trackme/pkg/types"
)

// decodeQUICVarintAt decodes a QUIC variable-length integer (RFC 9000 Section 16)
// from the hex string d, starting at hex-character offset pos. Returns the
// decoded value and the hex-character offset just past the varint.
func decodeQUICVarintAt(d string, pos int) (uint64, int, bool) {
	if pos+2 > len(d) {
		return 0, pos, false
	}
	firstByte := hexToInt(d[pos : pos+2])
	length := 1 << (firstByte >> 6) // 1, 2, 4 or 8 bytes, per the top 2 bits
	if pos+length*2 > len(d) {
		return 0, pos, false
	}
	value, err := strconv.ParseUint(d[pos:pos+length*2], 16, 64)
	if err != nil {
		return 0, pos, false
	}
	mask := uint64(1)<<(uint(length)*8-2) - 1
	return value & mask, pos + length*2, true
}

// ParseQUICTransportParameters decodes the value of a quic_transport_parameters
// extension (ext id 57, or legacy BoringSSL id 65445) into its individual
// id/value entries, per RFC 9000 Section 18.2. d is the extension data as a
// hex string. Data holds the raw wire bytes of the parameter (itself
// varint-encoded for integer parameters), base64-encoded; Value holds its
// decoded form where one is known - see decodeQUICTransportParamValue.
func ParseQUICTransportParameters(d string) []types.QUICTransportParam {
	var params []types.QUICTransportParam
	pos := 0
	for pos < len(d) {
		id, next, ok := decodeQUICVarintAt(d, pos)
		if !ok {
			break
		}
		pos = next

		length, next, ok := decodeQUICVarintAt(d, pos)
		if !ok {
			break
		}
		pos = next

		valLen := int(length) * 2
		if pos+valLen > len(d) {
			break
		}
		rawValue := d[pos : pos+valLen]
		pos += valLen

		isGrease := types.IsQUICTransportParamGrease(id)
		params = append(params, types.QUICTransportParam{
			ID:       id,
			IDHex:    types.HexID(id),
			Name:     types.GetQUICTransportParamName(id),
			Data:     hexToBase64(rawValue),
			Value:    decodeQUICTransportParamValue(id, isGrease, rawValue),
			IsGrease: isGrease,
		})
	}
	return params
}

// decodeQUICTransportParamValue returns the semantically decoded value for a
// transport parameter, when its shape is known. GREASE entries and
// opaque/connection-id parameters have no meaningful decoded form and return
// nil - their bytes remain available via Data.
func decodeQUICTransportParamValue(id uint64, isGrease bool, rawHex string) interface{} {
	if isGrease || rawHex == "" {
		return nil
	}
	switch quicTransportParamKinds[id] {
	case qtpKindInteger:
		if v, ok := decodeVarint(rawHex); ok {
			return v
		}
	case qtpKindVersionList:
		return decodeQUICVersionInformation(rawHex)
	}
	return nil
}

// decodeQUICVersion decodes a single 4-byte QUIC version number.
func decodeQUICVersion(hexValue string) types.QUICVersion {
	v, err := strconv.ParseUint(hexValue, 16, 32)
	if err != nil {
		return types.QUICVersion{VersionHex: "0x" + hexValue}
	}
	ver := uint32(v)
	return types.QUICVersion{
		Version:    ver,
		VersionHex: types.HexID(ver),
		IsGrease:   isGreaseQUICVersion(ver),
	}
}

// decodeQUICVersionInformation decodes the version_information parameter
// (id 0x11): the first 4 bytes are the chosen version, every subsequent
// 4-byte chunk is a version the client claims to support.
func decodeQUICVersionInformation(hexValue string) *types.QUICVersionInformation {
	if len(hexValue) < 8 || len(hexValue)%8 != 0 {
		return nil
	}
	versions := make([]types.QUICVersion, 0, len(hexValue)/8)
	for i := 0; i < len(hexValue); i += 8 {
		versions = append(versions, decodeQUICVersion(hexValue[i:i+8]))
	}
	return &types.QUICVersionInformation{Chosen: versions[0], Available: versions[1:]}
}

// quicTransportParamInitialRTT is Google's proprietary "initial RTT" transport
// parameter (id 0x3127 / 12583). curl-impersonate profiles may configure it as
// "AUTO" or "RANDOM" (both draw from the same randomized distribution, see
// quic_initial_rtt_auto_us in curl-impersonate's patch) or omit it entirely;
// real Chrome also varies its value per connection. Either way the actual
// bytes on the wire are indistinguishable, so the normalized fingerprint
// canonicalizes any observed value for this id to the literal "AUTO" rather
// than trying to preserve it, to avoid making every connection look unique.
const quicTransportParamInitialRTT = 0x3127

// Value "shapes" used to decide how to render a parameter's raw bytes. This
// mirrors the switch in curl-impersonate's quic_apply_transport_param(): most
// ids carry a single varint integer, id 0x11 carries a version list, and
// everything else (connection ids, tokens, and unmapped/proprietary ids) is
// opaque bytes.
const (
	qtpKindInteger = iota
	qtpKindVersionList
	qtpKindOpaque
)

var quicTransportParamKinds = map[uint64]int{
	0x01:                         qtpKindInteger, // max_idle_timeout
	0x03:                         qtpKindInteger, // max_udp_payload_size
	0x04:                         qtpKindInteger, // initial_max_data
	0x05:                         qtpKindInteger, // initial_max_stream_data_bidi_local
	0x06:                         qtpKindInteger, // initial_max_stream_data_bidi_remote
	0x07:                         qtpKindInteger, // initial_max_stream_data_uni
	0x08:                         qtpKindInteger, // initial_max_streams_bidi
	0x09:                         qtpKindInteger, // initial_max_streams_uni
	0x0a:                         qtpKindInteger, // ack_delay_exponent
	0x0b:                         qtpKindInteger, // max_ack_delay
	0x0e:                         qtpKindInteger, // active_connection_id_limit
	0x11:                         qtpKindVersionList,
	0x20:                         qtpKindInteger, // max_datagram_frame_size
	quicTransportParamInitialRTT: qtpKindInteger, // google_initial_rtt
}

// decodeVarint decodes hexValue as a single QUIC varint, requiring it to
// consume the entire string (as RFC 9000 Section 18.2 requires for
// integer-valued transport parameters).
func decodeVarint(hexValue string) (uint64, bool) {
	v, next, ok := decodeQUICVarintAt(hexValue, 0)
	if !ok || next != len(hexValue) {
		return 0, false
	}
	return v, true
}

// isGreaseQUICVersion reports whether a 32-bit QUIC version number matches
// curl-impersonate/Chrome's version GREASE pattern: every byte's low nibble
// is 0xa (see quic_version_grease in curl-impersonate's patch).
func isGreaseQUICVersion(v uint32) bool {
	return v&0x0f0f0f0f == 0x0a0a0a0a
}

// formatQUICVersionValue renders a single decoded QUIC version.
func formatQUICVersionValue(v types.QUICVersion) string {
	if v.IsGrease {
		return "GREASE"
	}
	return fmt.Sprintf("%d", v.Version)
}

// formatQUICVersionInformationValue renders a decoded version_information
// value as "chosen@available1,available2,...", matching curl-impersonate's
// config syntax (e.g. "1@1,GREASE").
func formatQUICVersionInformationValue(v *types.QUICVersionInformation) string {
	if v == nil {
		return ""
	}
	parts := make([]string, 0, len(v.Available))
	for _, av := range v.Available {
		parts = append(parts, formatQUICVersionValue(av))
	}
	return formatQUICVersionValue(v.Chosen) + "@" + strings.Join(parts, ",")
}

// formatQUICTransportParamValue renders a parameter's value for display:
// known integer parameters are decoded to decimal, the version list is
// decoded to "chosen@available,...", and everything else (connection ids,
// tokens, and proprietary/opaque ids like Chrome's 12584) is rendered as
// "0xHEX" (decoded from Data's base64) - the same syntax curl-impersonate's
// own config parser accepts for arbitrary raw parameter values.
func formatQUICTransportParamValue(p types.QUICTransportParam) string {
	switch v := p.Value.(type) {
	case uint64:
		return fmt.Sprintf("%d", v)
	case *types.QUICVersionInformation:
		return formatQUICVersionInformationValue(v)
	}
	if p.Data == "" {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(p.Data)
	if err != nil {
		return ""
	}
	return "0x" + hex.EncodeToString(raw)
}

func formatQUICTransportParamEntry(p types.QUICTransportParam, omitRandomValue bool) string {
	if p.IsGrease {
		return "GREASE"
	}
	if omitRandomValue && p.ID == quicTransportParamInitialRTT {
		return fmt.Sprintf("%d:AUTO", p.ID)
	}
	return fmt.Sprintf("%d:%s", p.ID, formatQUICTransportParamValue(p))
}

// GetQUICTransportParamsFingerprint builds a fingerprint string in wire
// order, formatted to resemble curl-impersonate's quic_transport_parameters
// config syntax (decimal integers, "0x"-prefixed opaque bytes, "chosen@list"
// version_information, bare "GREASE" tokens). Because TLS/QUIC extension
// permutation reorders parameters per connection, two connections from the
// same client won't necessarily produce an identical string here - use
// GetQUICTransportParamsFingerprintNormalized for order-independent
// comparison.
func GetQUICTransportParamsFingerprint(params []types.QUICTransportParam) string {
	parts := make([]string, 0, len(params))
	for _, p := range params {
		parts = append(parts, formatQUICTransportParamEntry(p, false))
	}
	return strings.Join(parts, ";")
}

// GetQUICTransportParamsFingerprintNormalized builds an order-independent
// fingerprint: entries are sorted by id (undoing TLS/QUIC extension
// permutation), GREASE entries are collapsed to a trailing "GREASE" token per
// occurrence, and Google's randomized "initial RTT" hint (id 12583) is
// rendered as "12583:AUTO" (mirroring curl-impersonate's own config
// placeholder for it) rather than its actual jittered value. Two connections
// declaring the same parameter set produce the same normalized fingerprint
// regardless of wire order or per-connection jitter/randomization.
func GetQUICTransportParamsFingerprintNormalized(params []types.QUICTransportParam) string {
	var stable []types.QUICTransportParam
	greaseCount := 0
	for _, p := range params {
		if p.IsGrease {
			greaseCount++
			continue
		}
		stable = append(stable, p)
	}
	sort.Slice(stable, func(i, j int) bool { return stable[i].ID < stable[j].ID })

	parts := make([]string, 0, len(stable)+greaseCount)
	for _, p := range stable {
		parts = append(parts, formatQUICTransportParamEntry(p, true))
	}
	for i := 0; i < greaseCount; i++ {
		parts = append(parts, "GREASE")
	}
	return strings.Join(parts, ";")
}

// GetQUICTransportParamsFingerprintHash returns the MD5 hash of a fingerprint.
func GetQUICTransportParamsFingerprintHash(fingerprint string) string {
	return fmt.Sprintf("%x", md5.Sum([]byte(fingerprint)))
}
