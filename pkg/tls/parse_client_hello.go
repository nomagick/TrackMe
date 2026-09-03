package tls

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/pagpeter/trackme/pkg/types"
)

type Extension struct {
	Type   string
	Length int
	Data   string
}

type ClientHello struct {
	Length             int
	Version            int // TLS version, always 1.2 because of middleboxes
	ClientRandom       string
	SessionID          string
	CipherSuites       []uint16
	CompressionMethods string
	AllExtensions      []int
	Extensions         []interface{}

	SupportedProtos   []string
	SupportedPoints   []uint8
	SupportedVersions []uint8
	SupportedCurves   []uint16

	// For the PeetPrint
	SupportedTLSVersions      []int
	SupportedProtocols        []string
	SignatureAlgorithms       []int
	PSKKeyExchangeMode        int
	CertCompressionAlgorithms []int

	// QUICTransportParameters holds the decoded quic_transport_parameters
	// extension (only present on QUIC/HTTP3 ClientHellos)
	QUICTransportParameters []types.QUICTransportParam
}

func hexToInt(hex string) int {
	value, _ := strconv.ParseInt(hex, 16, 64)
	return int(value)
}

func hexToString(in string) string {
	value, _ := hex.DecodeString(in)
	return string(value)
}

// hexToBase64 re-encodes a hex string as base64, for raw-byte fields ("data")
// where base64 is ~25% more compact than hex and more familiar to most JSON
// API consumers.
func hexToBase64(in string) string {
	value, err := hex.DecodeString(in)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(value)
}

func parsePacketType(ch string, c int) (string, int) {
	if len(ch) < c+2 {
		return "", c
	}
	pType := ch[c : c+2]
	if pType == "01" {
		return "CLIENT_HELLO", c + 2
	} else if pType == "02" {
		return "SERVER_HELLO", c + 2
	} else {
		return pType, c
	}
}

func parsePacketLength(ch string, c int) (int, int) {
	if len(ch) < c+6 {
		return 0, c
	}
	length := ch[c : c+6]
	return hexToInt(length), c + 6
}

func parseTLSVersion(ch string, c int) (int, int) {
	if len(ch) < c+4 {
		return 0, c
	}
	v := ch[c : c+4]
	return hexToInt(v), c + 4
}

func parseClientRandom(ch string, c int) (string, int) {
	if len(ch) < c+64 {
		return "", c
	}
	cr := ch[c : c+64]
	return cr, c + 64
}

func parseSessionID(ch string, c int) (string, int) {
	if len(ch) < c+2 {
		return "", c
	}
	length_raw := ch[c : c+2]
	c += 2
	length := hexToInt(length_raw) * 2
	if len(ch) < c+length {
		return "", c
	}
	sid := ch[c : c+length]
	return sid, c + length
}

func parseCipherSuites(ch string, c int) ([]uint16, int) {
	if len(ch) < c+4 {
		return nil, c
	}
	length_raw := ch[c : c+4]
	c += 4
	length := hexToInt(length_raw) * 2
	if len(ch) < c+length {
		return nil, c
	}
	rawSuites := ch[c : c+length]
	suites := []uint16{}
	tmpC := 0
	for tmpC+4 <= len(rawSuites) {
		suites = append(suites, uint16(hexToInt(rawSuites[tmpC:tmpC+4])))
		tmpC += 4
	}

	return suites, c + length
}

func parseCompressionMethods(ch string, c int) (string, int) {
	if len(ch) < c+2 {
		return "", c
	}
	length_raw := ch[c : c+2]
	length := hexToInt(length_raw) * 2
	c += 2
	if len(ch) < c+length {
		return "", c
	}
	return "0x" + ch[c:c+length], c + length
}

func parseExtensions(ch string, c int) ([]Extension, int) {
	if len(ch) < c+4 {
		return nil, c
	}
	length_raw := ch[c : c+4]
	length := hexToInt(length_raw) * 2
	c += 4

	if len(ch) < c+length {
		return nil, c
	}
	rawExtensions := ch[c : c+length]
	extensions := []Extension{}
	tmpC := 0

	for {
		if tmpC+8 > len(rawExtensions) {
			break
		}
		ext := Extension{}
		ext.Type = rawExtensions[tmpC : tmpC+4]
		tmpC += 4
		ext.Length = hexToInt(rawExtensions[tmpC:tmpC+4]) * 2
		tmpC += 4
		if tmpC+ext.Length > len(rawExtensions) {
			break
		}
		ext.Data = rawExtensions[tmpC : tmpC+ext.Length]
		tmpC += ext.Length
		extensions = append(extensions, ext)
		if tmpC >= len(rawExtensions) {
			break
		}
	}
	return extensions, c + length
}

// DEBUG
func PrettyPrintClientHello(ch ClientHello) {
	fmt.Println("\t======")
	fmt.Println("Packet length:\n\t", ch.Length)
	fmt.Println("TLS version:\n\t", ch.Version)
	fmt.Println("Client random:\n\t", ch.ClientRandom)
	fmt.Println("Session ID:\n\t", ch.SessionID)
	fmt.Println("Cipher suites:")
	for _, suite := range ch.CipherSuites {
		fmt.Println("\t", suite)
	}
	fmt.Println("Compression methods:\n\t", ch.CompressionMethods)
	fmt.Println("Extensions:")
	for _, ext := range ch.Extensions {
		fmt.Println("\t", ext)
	}
}

func getOrReturnOG(in string, arr map[string]string) string {
	if val, ok := arr[in]; ok {
		return val
	} else {
		return in
	}
}

func parseRawExtensions(exts []Extension, chp ClientHello) ([]interface{}, ClientHello) {
	var parsed []interface{}
	for _, ext := range exts {
		t := ext.Type
		l := ext.Length
		d := ext.Data
		id := hexToInt(t)
		idHex := types.HexID(id)
		isGrease := types.IsGrease("0x" + strings.ToUpper(t))
		dataB64 := hexToBase64(d)

		var tmp interface{}
		switch t {
		case "0000": // server_name
			c := struct {
				ID                   int    `json:"id"`
				IDHex                string `json:"id_hex"`
				IsGrease             bool   `json:"is_grease,omitempty"`
				Name                 string `json:"name"`
				Data                 string `json:"data"`
				ServerNameListLength int    `json:"-"`
				ServerNameType       string `json:"-"`
				ServerNameLength     int    `json:"-"`
				ServerName           string `json:"server_name"`
			}{}
			c.ID = id
			c.IDHex = idHex
			c.IsGrease = isGrease
			c.Name = "server_name"
			c.Data = dataB64
			if len(d) < 10 {
				tmp = c
				break
			}
			c.ServerNameListLength = hexToInt(d[0:4])
			serverNameType := "host_name"
			if d[4:6] != "00" {
				serverNameType = "0x" + d[4:6]
			}
			c.ServerNameType = serverNameType
			c.ServerNameLength = hexToInt(d[6:10])
			c.ServerName = hexToString(d[10:])

			tmp = c
		case "0005", "0011": // status_request, status_request_v2
			// https://www.rfc-editor.org/rfc/rfc6066#section-8
			// CertificateStatusType status_type (1 byte);
			// ResponderID responder_id_list<0..2^16-1> (2-byte length prefix);
			// Extensions request_extensions (2-byte length prefix).
			type StatusRequest struct {
				CertificateStatusType   string `json:"certificate_status_type"`
				ResponderIDListLength   int    `json:"responder_id_list_length"`
				RequestExtensionsLength int    `json:"request_extensions_length"`
			}

			var name = "status_request"
			if t == "0011" {
				name = "status_request_v2"
			}

			base := struct {
				ID       int    `json:"id"`
				IDHex    string `json:"id_hex"`
				IsGrease bool   `json:"is_grease,omitempty"`
				Name     string `json:"name"`
				Data     string `json:"data"`
			}{ID: id, IDHex: idHex, IsGrease: isGrease, Name: name, Data: dataB64}

			if len(d) < 10 {
				tmp = base
				break
			}

			statusType := hexToInt(d[0:2])
			responderIDListLength := hexToInt(d[2:6])
			pos := 6 + responderIDListLength*2
			if pos+4 > len(d) {
				tmp = base
				break
			}
			requestExtensionsLength := hexToInt(d[pos : pos+4])
			pos += 4
			if pos+requestExtensionsLength*2 > len(d) {
				tmp = base
				break
			}

			tmp = struct {
				ID            int           `json:"id"`
				IDHex         string        `json:"id_hex"`
				IsGrease      bool          `json:"is_grease,omitempty"`
				Name          string        `json:"name"`
				Data          string        `json:"data"`
				StatusRequest StatusRequest `json:"status_request"`
			}{
				ID:       id,
				IDHex:    idHex,
				IsGrease: isGrease,
				Name:     name,
				Data:     dataB64,
				StatusRequest: StatusRequest{
					CertificateStatusType:   fmt.Sprintf("OSCP (%d)", statusType),
					ResponderIDListLength:   responderIDListLength,
					RequestExtensionsLength: requestExtensionsLength,
				},
			}
		case "000a": // supported_groups
			c := struct {
				ID              int             `json:"id"`
				IDHex           string          `json:"id_hex"`
				IsGrease        bool            `json:"is_grease,omitempty"`
				Name            string          `json:"name"`
				Data            string          `json:"data"`
				SupportedGroups []types.NamedID `json:"supported_groups"`
			}{}
			c.ID = id
			c.IDHex = idHex
			c.IsGrease = isGrease
			c.Name = "supported_groups"
			c.Data = dataB64
			if len(d) < 4 {
				tmp = c
				break
			}
			length := hexToInt(d[0:4])
			tmpC := 4
			for tmpC <= length*2 && tmpC+4 <= len(d) {
				val := d[tmpC : tmpC+4]
				curveID := uint16(hexToInt(val))
				if types.IsGrease("0x" + strings.ToUpper(val)) {
					chp.SupportedCurves = append(chp.SupportedCurves, 6969)
					c.SupportedGroups = append(c.SupportedGroups, types.NamedID{ID: curveID, IDHex: types.HexID(curveID), Name: "GREASE", IsGrease: true})
				} else {
					chp.SupportedCurves = append(chp.SupportedCurves, curveID)
					c.SupportedGroups = append(c.SupportedGroups, types.NamedID{ID: curveID, IDHex: types.HexID(curveID), Name: types.GetCurveNameByID(curveID)})
				}
				tmpC += 4
			}
			tmp = c
		case "000b": // ec_point_formats
			c := struct {
				ID           int      `json:"id"`
				IDHex        string   `json:"id_hex"`
				IsGrease     bool     `json:"is_grease,omitempty"`
				Name         string   `json:"name"`
				Data         string   `json:"data"`
				PointFormats []string `json:"elliptic_curves_point_formats"`
			}{}
			c.ID = id
			c.IDHex = idHex
			c.IsGrease = isGrease
			c.Name = "ec_point_formats"
			c.Data = dataB64
			// length := hexToInt(d[0:1])
			i := 2
			for {
				if len(d) >= i+2 {
					val := d[i : i+2]
					i += 2
					c.PointFormats = append(c.PointFormats, "0x"+val)
					chp.SupportedPoints = append(chp.SupportedPoints, uint8(hexToInt(val)))
				} else {
					break
				}
			}

			tmp = c
		case "000d", "0035": // signature_algorithms, signature_algorithms_cert
			c := struct {
				ID         int             `json:"id"`
				IDHex      string          `json:"id_hex"`
				IsGrease   bool            `json:"is_grease,omitempty"`
				Name       string          `json:"name"`
				Data       string          `json:"data"`
				AlgsLength int             `json:"-"`
				Algorithms []types.NamedID `json:"signature_algorithms"`
			}{
				ID:       id,
				IDHex:    idHex,
				IsGrease: isGrease,
				Name:     "signature_algorithms",
				Data:     dataB64,
			}

			if t == "0035" {
				c.Name = "signature_algorithms_cert"
			}

			if len(d) < 4 {
				tmp = c
				break
			}
			c.AlgsLength = hexToInt(d[0:4]) / 2

			tmpC := 4
			for tmpC <= (c.AlgsLength*4) && tmpC+4 <= len(d) {
				algHex := d[tmpC : tmpC+4]
				asInt := uint16(hexToInt(algHex))
				chp.SignatureAlgorithms = append(chp.SignatureAlgorithms, int(asInt))
				algIsGrease := types.IsGrease("0x" + strings.ToUpper(algHex))
				algName := types.GetSignatureNameByID(asInt)
				if algIsGrease {
					algName = "GREASE"
				}
				c.Algorithms = append(c.Algorithms, types.NamedID{ID: asInt, IDHex: types.HexID(asInt), Name: algName, IsGrease: algIsGrease})
				tmpC += 4
			}
			tmp = c
		case "0010": // application_layer_protocol_negotiation
			c := struct {
				ID                  int      `json:"id"`
				IDHex               string   `json:"id_hex"`
				IsGrease            bool     `json:"is_grease,omitempty"`
				Name                string   `json:"name"`
				Data                string   `json:"data"`
				ALPNExtensionLength int      `json:"-"`
				Protocols           []string `json:"protocols"`
			}{
				ID:       id,
				IDHex:    idHex,
				IsGrease: isGrease,
				Name:     "application_layer_protocol_negotiation",
				Data:     dataB64,
			}
			if len(d) < 4 {
				tmp = c
				break
			}
			c.ALPNExtensionLength = hexToInt(d[0:4])
			tmpC := 4
			for tmpC <= c.ALPNExtensionLength*2 && tmpC+2 <= len(d) {
				length := hexToInt(d[tmpC:tmpC+2]) * 2
				tmpC += 2
				if tmpC+length > len(d) {
					break
				}
				proto := d[tmpC : tmpC+length]
				tmpC += length
				c.Protocols = append(c.Protocols, hexToString(proto))
				chp.SupportedProtocols = append(chp.SupportedProtocols, hexToString(proto))
			}

			tmp = c
		case "0012": // signed_certificate_timestamp
			tmp = struct {
				ID       int    `json:"id"`
				IDHex    string `json:"id_hex"`
				IsGrease bool   `json:"is_grease,omitempty"`
				Name     string `json:"name"`
				Data     string `json:"data"`
			}{
				ID:       id,
				IDHex:    idHex,
				IsGrease: isGrease,
				Name:     "signed_certificate_timestamp",
				Data:     dataB64,
			}
		case "0015": // padding
			tmp = struct {
				ID                int    `json:"id"`
				IDHex             string `json:"id_hex"`
				IsGrease          bool   `json:"is_grease,omitempty"`
				Name              string `json:"name"`
				Data              string `json:"data"`
				PaddingDataLength int    `json:"padding_data_length"`
			}{
				ID:                id,
				IDHex:             idHex,
				IsGrease:          isGrease,
				Name:              "padding",
				Data:              dataB64,
				PaddingDataLength: len(d),
			}
		case "0017": // extended_master_secret
			c := struct {
				ID                       int    `json:"id"`
				IDHex                    string `json:"id_hex"`
				IsGrease                 bool   `json:"is_grease,omitempty"`
				Name                     string `json:"name"`
				Data                     string `json:"data"`
				MasterSecretData         string `json:"master_secret_data"`
				ExtendedMasterSecretData string `json:"extended_master_secret_data"`
				Length                   int    `json:"-"`
			}{}
			c.ID = id
			c.IDHex = idHex
			c.IsGrease = isGrease
			c.Name = "extended_master_secret"
			c.Data = dataB64
			if l < 4 {
				tmp = c
				break
			}
			length := d[0:4]
			c.MasterSecretData = d[4:]
			if length == "" {
				c.Length = 0
			} else {
				c.Length = hexToInt(length)
			}
			tmp = c
		case "001b": // compress_certificate
			c := struct {
				ID         int             `json:"id"`
				IDHex      string          `json:"id_hex"`
				IsGrease   bool            `json:"is_grease,omitempty"`
				Name       string          `json:"name"`
				Data       string          `json:"data"`
				AlgsLength int             `json:"-"`
				Algorithms []types.NamedID `json:"algorithms"`
			}{}
			c.ID = id
			c.IDHex = idHex
			c.IsGrease = isGrease
			c.Name = "compress_certificate"
			c.Data = dataB64
			if len(d) < 2 {
				tmp = c
				break
			}
			c.AlgsLength = hexToInt(d[:2])
			count := 2
			mapping := map[uint16]string{
				1: "zlib",
				2: "brotli",
				3: "zstd",
			}
			for len(c.Algorithms)*2 < c.AlgsLength && count+4 <= len(d) {
				algID := uint16(hexToInt(d[count : count+4]))
				chp.CertCompressionAlgorithms = append(chp.CertCompressionAlgorithms, int(algID))
				algName, ok := mapping[algID]
				if !ok {
					algName = fmt.Sprintf("unknown_%d", algID)
				}
				c.Algorithms = append(c.Algorithms, types.NamedID{ID: algID, IDHex: types.HexID(algID), Name: algName})
				count += 4
			}
			tmp = c
		case "0022": // delegated_credentials
			c := struct {
				ID                      int             `json:"id"`
				IDHex                   string          `json:"id_hex"`
				IsGrease                bool            `json:"is_grease,omitempty"`
				Name                    string          `json:"name"`
				Data                    string          `json:"data"`
				SignatureHashAlgorithms []types.NamedID `json:"signature_hash_algorithms"`
			}{}
			c.ID = id
			c.IDHex = idHex
			c.IsGrease = isGrease
			c.Name = "delegated_credentials"
			c.Data = dataB64
			if len(d) < 4 {
				tmp = c
				break
			}
			length := hexToInt(d[0:4]) * 2
			tmpC := 4
			for len(c.SignatureHashAlgorithms)*4 < length && tmpC+4 <= len(d) {
				algHex := d[tmpC : tmpC+4]
				algID := uint16(hexToInt(algHex))
				tmpC += 4
				algIsGrease := types.IsGrease("0x" + strings.ToUpper(algHex))
				algName := types.GetSignatureNameByID(algID)
				if algIsGrease {
					algName = "GREASE"
				}
				c.SignatureHashAlgorithms = append(c.SignatureHashAlgorithms, types.NamedID{ID: algID, IDHex: types.HexID(algID), Name: algName, IsGrease: algIsGrease})
			}
			tmp = c

		case "002b": // supported_versions
			c := struct {
				ID             int             `json:"id"`
				IDHex          string          `json:"id_hex"`
				IsGrease       bool            `json:"is_grease,omitempty"`
				Name           string          `json:"name"`
				Data           string          `json:"data"`
				VersionsLength int             `json:"-"`
				Versions       []types.NamedID `json:"versions"`
			}{}
			c.ID = id
			c.IDHex = idHex
			c.IsGrease = isGrease
			c.Name = "supported_versions"
			c.Data = dataB64
			if len(d) < 2 {
				tmp = c
				break
			}
			c.VersionsLength = hexToInt(d[:2])
			count := 2
			versionNames := map[uint16]string{
				0x0304: "TLS 1.3",
				0x0303: "TLS 1.2",
				0x0302: "TLS 1.1",
				0x0301: "TLS 1.0",
			}
			for len(c.Versions)*2 < c.VersionsLength && count+4 <= len(d) {
				verHex := d[count : count+4]
				verID := uint16(hexToInt(verHex))
				if types.IsGrease("0x" + strings.ToUpper(verHex)) {
					chp.SupportedTLSVersions = append(chp.SupportedTLSVersions, -1)
					c.Versions = append(c.Versions, types.NamedID{ID: verID, IDHex: types.HexID(verID), Name: "GREASE", IsGrease: true})
				} else {
					chp.SupportedTLSVersions = append(chp.SupportedTLSVersions, int(verID))
					verName, ok := versionNames[verID]
					if !ok {
						verName = fmt.Sprintf("0x%04x", verID)
					}
					c.Versions = append(c.Versions, types.NamedID{ID: verID, IDHex: types.HexID(verID), Name: verName})
				}
				count += 4
			}
			tmp = c
		case "002d": // psk_key_exchange_modes
			// https://www.rfc-editor.org/rfc/rfc8446#section-4.2.9
			mapping := map[uint16]string{
				0: "psk",
				1: "psk_dhe_ke",
			}

			c := struct {
				ID                        int           `json:"id"`
				IDHex                     string        `json:"id_hex"`
				IsGrease                  bool          `json:"is_grease,omitempty"`
				Name                      string        `json:"name"`
				Data                      string        `json:"data"`
				PSKKeyExchangeModesLength int           `json:"-"`
				PSKKeyExchangeMode        types.NamedID `json:"PSK_Key_Exchange_Mode"`
			}{}
			c.ID = id
			c.IDHex = idHex
			c.IsGrease = isGrease
			c.Name = "psk_key_exchange_modes"
			c.Data = dataB64
			if len(d) < 4 {
				tmp = c
				break
			}

			c.PSKKeyExchangeModesLength = hexToInt(d[0:2])
			modeID := uint16(hexToInt(d[2:4]))
			modeName, ok := mapping[modeID]
			if !ok {
				modeName = fmt.Sprintf("unknown_%d", modeID)
			}
			c.PSKKeyExchangeMode = types.NamedID{ID: modeID, IDHex: types.HexID(modeID), Name: modeName}
			chp.PSKKeyExchangeMode = int(modeID)
			tmp = c
		case "0033": // key_share
			c := struct {
				ID         int                   `json:"id"`
				IDHex      string                `json:"id_hex"`
				IsGrease   bool                  `json:"is_grease,omitempty"`
				Name       string                `json:"name"`
				Data       string                `json:"data"`
				SharedKeys []types.KeyShareEntry `json:"shared_keys"`
			}{}
			c.ID = id
			c.IDHex = idHex
			c.IsGrease = isGrease
			c.Name = "key_share"
			c.Data = dataB64
			tmp = c
			if len(d) <= 4 {
				break
			}
			length := hexToInt(d[0:4]) * 2
			if len(d) < length+2 {
				break
			}

			tmpC := 4
			for tmpC < length {
				groupHex := d[tmpC : tmpC+4]
				groupID := uint16(hexToInt(groupHex))
				tmpC += 4
				keyLength := hexToInt(d[tmpC:tmpC+4]) * 2
				tmpC += 4
				data := d[tmpC : tmpC+keyLength]
				tmpC += keyLength

				groupIsGrease := types.IsGrease("0x" + strings.ToUpper(groupHex))
				groupName := types.GetCurveNameByID(groupID)
				if groupIsGrease {
					groupName = "GREASE"
				}
				c.SharedKeys = append(c.SharedKeys, types.KeyShareEntry{ID: groupID, IDHex: types.HexID(groupID), Name: groupName, IsGrease: groupIsGrease, Data: hexToBase64(data)})
			}
			tmp = c
		case "4469", "44cd": // application_settings
			c := struct {
				ID         int      `json:"id"`
				IDHex      string   `json:"id_hex"`
				IsGrease   bool     `json:"is_grease,omitempty"`
				Name       string   `json:"name"`
				Data       string   `json:"data"`
				ALPSLength int      `json:"-"`
				Protocols  []string `json:"protocols"`
			}{}
			c.ID = id
			c.IDHex = idHex
			c.IsGrease = isGrease
			c.Data = dataB64

			c.Name = "application_settings_old"
			if t == "44cd" {
				// https://chromestatus.com/feature/5149147365900288
				c.Name = "application_settings"
			}

			tmp = c
			if len(d) <= 4 {
				break
			}
			c.ALPSLength = hexToInt(d[0:4])
			if len(d) < c.ALPSLength*2+4 {
				break
			}
			tmpC := 4
			for tmpC < c.ALPSLength*2 {
				length := hexToInt(d[tmpC:tmpC+2]) * 2
				tmpC += 2
				c.Protocols = append(c.Protocols, hexToString(d[tmpC:tmpC+length]))
				tmpC += length
			}
			tmp = c
		case "0039", "ffa5": // quic_transport_parameters, legacy boringssl codepoint
			name := "quic_transport_parameters"
			if t == "ffa5" {
				name = "extensionQUICTransportParamsLegacy (boringssl)"
			}
			c := struct {
				ID         int                        `json:"id"`
				IDHex      string                     `json:"id_hex"`
				IsGrease   bool                       `json:"is_grease,omitempty"`
				Name       string                     `json:"name"`
				Data       string                     `json:"data"`
				Parameters []types.QUICTransportParam `json:"quic_transport_parameters"`
			}{ID: id, IDHex: idHex, IsGrease: isGrease, Name: name, Data: dataB64}
			c.Parameters = ParseQUICTransportParameters(d)
			chp.QUICTransportParameters = c.Parameters
			tmp = c
		case "ca34": // trust_anchors
			// https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/
			c := struct {
				ID           int                   `json:"id"`
				IDHex        string                `json:"id_hex"`
				IsGrease     bool                  `json:"is_grease,omitempty"`
				Name         string                `json:"name"`
				Data         string                `json:"data"`
				TrustAnchors []types.TrustAnchorID `json:"trust_anchors"`
			}{ID: id, IDHex: idHex, IsGrease: isGrease, Name: "trust_anchors", Data: dataB64}
			c.TrustAnchors = ParseTrustAnchors(d)
			tmp = c
		default:
			if isGrease {
				tmp = struct {
					ID       int    `json:"id"`
					IDHex    string `json:"id_hex"`
					IsGrease bool   `json:"is_grease,omitempty"`
					Name     string `json:"name"`
					Data     string `json:"data"`
				}{
					ID:       id,
					IDHex:    idHex,
					IsGrease: isGrease,
					Name:     "GREASE",
					Data:     dataB64,
				}
			} else {
				tmp = struct {
					ID       int    `json:"id"`
					IDHex    string `json:"id_hex"`
					IsGrease bool   `json:"is_grease,omitempty"`
					Name     string `json:"name"`
					Data     string `json:"data"`
				}{
					ID:       id,
					IDHex:    idHex,
					IsGrease: isGrease,
					Name:     types.GetExtensionNameByID(uint16(id)),
					Data:     dataB64,
				}
			}
		}
		parsed = append(parsed, tmp)
	}
	return parsed, chp
}

// Gets the ClientHello as hex bytes
func ParseClientHello(ch string) ClientHello {
	chp := ClientHello{}
	var c int = 0 // Cursor - current byte thats being read
	packetType, c := parsePacketType(ch, c)
	if packetType != "CLIENT_HELLO" {
		log.Println("Packet type not supported:", packetType)
		return chp
	}

	chp.Length, c = parsePacketLength(ch, c)
	chp.Version, c = parseTLSVersion(ch, c)
	if chp.Version != 771 && chp.Version != 772 {
		log.Println("TLS Version not supported:", chp.Version)
		return chp
	}
	chp.ClientRandom, c = parseClientRandom(ch, c)
	chp.SessionID, c = parseSessionID(ch, c)
	chp.CipherSuites, c = parseCipherSuites(ch, c)
	chp.CompressionMethods, c = parseCompressionMethods(ch, c)
	exts, _ := parseExtensions(ch, c)
	for _, ext := range exts {
		chp.AllExtensions = append(chp.AllExtensions, hexToInt(ext.Type))
	}
	parsed, chp := parseRawExtensions(exts, chp)
	chp.Extensions = parsed
	return chp
}
