package http

import (
	"crypto/md5"
	"fmt"
	"strings"

	"github.com/pagpeter/trackme/pkg/types"
)

// IsHTTP3SettingGrease reports whether id falls in the HTTP/3 SETTINGS GREASE
// space reserved by RFC 9114 Section 7.2.4.1 (0x1f * N + 0x21). Guards
// against underflow for id < 0x21, which would otherwise wrap around on
// uint64 subtraction and false-positive at id == 17.
func IsHTTP3SettingGrease(id uint64) bool {
	return id >= 0x21 && (id-0x21)%0x1f == 0
}

// GetHTTP3SettingName returns the name for a known HTTP/3 setting ID
func GetHTTP3SettingName(id uint64) string {
	switch id {
	case 0x1:
		return "SETTINGS_QPACK_MAX_TABLE_CAPACITY"
	case 0x6:
		return "SETTINGS_MAX_FIELD_SECTION_SIZE"
	case 0x7:
		return "SETTINGS_QPACK_BLOCKED_STREAMS"
	case 0x8:
		return "SETTINGS_ENABLE_CONNECT_PROTOCOL"
	case 0x33:
		return "SETTINGS_H3_DATAGRAM"
	default:
		if IsHTTP3SettingGrease(id) {
			return "GREASE"
		}
		return fmt.Sprintf("UNKNOWN_%d", id)
	}
}

// GetHTTP3SettingsFingerprint generates a fingerprint string from HTTP/3 settings
// Format: "id:value;id:value;...|header_order"
func GetHTTP3SettingsFingerprint(settings []types.Http3SettingPair, headerOrder string) string {
	var parts []string
	for _, s := range settings {
		parts = append(parts, fmt.Sprintf("%d:%d", s.ID, s.Value))
	}
	fp := strings.Join(parts, ";")
	if headerOrder != "" {
		fp += "|" + headerOrder
	}
	return fp
}

// GetHTTP3FingerprintHash returns MD5 hash of the fingerprint
func GetHTTP3FingerprintHash(fingerprint string) string {
	return fmt.Sprintf("%x", md5.Sum([]byte(fingerprint)))
}

// GetHTTP3HeaderOrder extracts pseudo-header order from headers
// Headers are in format "key: value"
// Returns format like "m,a,s,p" for :method, :authority, :scheme, :path
func GetHTTP3HeaderOrder(headers []string) string {
	var order []string
	for _, h := range headers {
		if strings.HasPrefix(h, ":") {
			// Header format is ":name: value", extract name
			parts := strings.SplitN(h, ": ", 2)
			if len(parts) >= 1 {
				name := parts[0][1:] // Remove leading ":"
				if len(name) > 0 {
					order = append(order, string(name[0]))
				}
			}
		}
	}
	return strings.Join(order, ",")
}
