package types

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
)

type TLSDetails struct {
	Ciphers          []NamedID     `json:"ciphers"`
	Extensions       []interface{} `json:"extensions"`
	RecordVersion    string        `json:"tls_version_record"`
	NegotiatedVesion string        `json:"tls_version_negotiated"`

	JA3     string `json:"ja3"`
	JA3Hash string `json:"ja3_hash"`

	JA4   string `json:"ja4"`
	JA4_r string `json:"ja4_r"`

	PeetPrint     string `json:"peetprint"`
	PeetPrintHash string `json:"peetprint_hash"`

	ClientRandom string `json:"client_random"`
	SessionID    string `json:"session_id"`
	RawBytes     string `json:"-"`
	RawB64       string `json:"-"`
}

type Http1Details struct {
	Headers []string `json:"headers"`
}

type Http2Details struct {
	AkamaiFingerprint     string        `json:"akamai_fingerprint"`
	AkamaiFingerprintHash string        `json:"akamai_fingerprint_hash"`
	SendFrames            []ParsedFrame `json:"sent_frames"`
	Headers               []string      `json:"headers,omitempty"`
}

type Http3Details struct {
	Used0RTT                                         bool                 `json:"used_0rtt"`
	SupportsDatagrams                                bool                 `json:"supports_datagrams"`
	SupportsStreamResetPartialDelivery               bool                 `json:"supports_stream_reset_partial_delivery"`
	Version                                          uint32               `json:"version"`
	GSO                                              bool                 `json:"gso"`
	Settings                                         []Http3SettingPair   `json:"settings"`
	AkamaiFingerprint                                string               `json:"akamai_fingerprint"`
	AkamaiFingerprintHash                            string               `json:"akamai_fingerprint_hash"`
	Headers                                          []string             `json:"headers,omitempty"`
	QUICTransportParameters                          []QUICTransportParam `json:"quic_transport_parameters,omitempty"`
	QUICTransportParametersFingerprint               string               `json:"quic_transport_parameters_fingerprint,omitempty"`
	QUICTransportParametersFingerprintHash           string               `json:"quic_transport_parameters_fingerprint_hash,omitempty"`
	QUICTransportParametersFingerprintNormalized     string               `json:"quic_transport_parameters_fingerprint_normalized,omitempty"`
	QUICTransportParametersFingerprintNormalizedHash string               `json:"quic_transport_parameters_fingerprint_normalized_hash,omitempty"`
}

// HexIDInt is the set of integer types used for registry/wire ids across this
// package (extension types, cipher suites, curves, QUIC transport param ids,
// HTTP2/3 setting ids, ...).
type HexIDInt interface {
	~int | ~uint16 | ~uint32 | ~uint64
}

// HexID formats a registry id as a lowercase "0x"-prefixed hex string. Some
// ids (e.g. QUIC transport parameter GREASE ids, RFC 9000 Section 18.1) are
// drawn from nearly the full 62-bit QUIC varint space and read as huge,
// unfamiliar decimal numbers - the hex form is generally more recognizable
// and easier to compare against spec/capture references.
func HexID[T HexIDInt](id T) string {
	return fmt.Sprintf("0x%x", id)
}

// Http3SettingPair represents a single HTTP/3 setting for fingerprinting
type Http3SettingPair struct {
	ID       uint64 `json:"id"`
	IDHex    string `json:"id_hex"`
	Name     string `json:"name"`
	Value    uint64 `json:"value"`
	IsGrease bool   `json:"is_grease,omitempty"`
}

// Http2SettingPair represents a single HTTP/2 SETTINGS parameter, mirroring
// Http3SettingPair. Exposed alongside ParsedFrame.Settings (which keeps its
// existing pre-formatted string shape for backward compatibility).
type Http2SettingPair struct {
	ID    uint16 `json:"id"`
	IDHex string `json:"id_hex"`
	Name  string `json:"name"`
	Value uint32 `json:"value"`
}

// QUICTransportParam represents a single QUIC transport parameter (RFC 9000
// Section 18.2) parsed from the quic_transport_parameters TLS extension.
type QUICTransportParam struct {
	ID    uint64 `json:"id"`
	IDHex string `json:"id_hex"`
	Name  string `json:"name"`
	Data  string `json:"data"` // base64-encoded raw value bytes, as sent on the wire

	// Value holds the semantically decoded form of Data, when the
	// parameter's shape is known: uint64 for scalar parameters (e.g.
	// max_idle_timeout), *QUICVersionInformation for version_information.
	// It's nil for GREASE entries and opaque/connection-id parameters that
	// have no meaningful decoded form beyond their raw bytes.
	Value    interface{} `json:"value,omitempty"`
	IsGrease bool        `json:"is_grease,omitempty"`
}

// QUICVersion represents a single QUIC version number found in the
// version_information transport parameter (id 0x11).
type QUICVersion struct {
	Version    uint32 `json:"version,omitempty"`
	VersionHex string `json:"version_hex"`
	IsGrease   bool   `json:"is_grease,omitempty"`
}

// QUICVersionInformation is the decoded form of the version_information
// transport parameter (the QUIC version negotiation compatible-versions
// extension): the version the client chose to use, plus every version it
// claims to support.
type QUICVersionInformation struct {
	Chosen    QUICVersion   `json:"chosen"`
	Available []QUICVersion `json:"available"`
}

// NamedID pairs a registry id with its resolved name, for any wire value
// drawn from a numeric registry (cipher suites, curves, signature algorithms,
// TLS versions, cert compression algorithms, PSK key exchange modes, ...).
// Used in place of a bare display string so callers get the id without
// having to parse it back out of the name.
type NamedID struct {
	ID       uint16 `json:"id"`
	IDHex    string `json:"id_hex"`
	Name     string `json:"name"`
	IsGrease bool   `json:"is_grease,omitempty"`
}

// TrustAnchorID represents a single entry of the trust_anchors extension
// (draft-ietf-tls-trust-anchor-ids). A trust anchor ID is an OID under the
// 1.3.6.1.4.1 (IANA Private Enterprise Number) arc, carried on the wire as
// the contents octets of that OID's relative-OID DER encoding.
type TrustAnchorID struct {
	ID   string `json:"id,omitempty"` // dotted decimal relative OID, e.g. "32473.1"
	Data string `json:"data"`         // base64-encoded raw binary representation
	// Malformed is set when Data is not a valid relative OID encoding, in
	// which case ID is empty.
	Malformed bool `json:"malformed,omitempty"`
}

// KeyShareEntry represents a single entry of the key_share extension: the
// named group plus its raw key exchange data.
type KeyShareEntry struct {
	ID       uint16 `json:"id"`
	IDHex    string `json:"id_hex"`
	Name     string `json:"name"`
	IsGrease bool   `json:"is_grease,omitempty"`
	Data     string `json:"data"` // base64-encoded raw key exchange data
}

type Http3Settings struct {
	EnableDatagrams       bool               `json:"enable_datagrams"`
	EnableExtendedConnect bool               `json:"enable_extended_connect"`
	Other                 map[uint64]uint64  `json:"other,omitempty"`
	RawSettings           []Http3SettingPair `json:"settings,omitempty"`
}

type IPDetails struct {
	DF          int    `json:"df,omitempty"`
	HDRLength   int    `json:"hdr_length,omitempty"`
	ID          int    `json:"id,omitempty"`
	MF          int    `json:"mf,omitempty"`
	NXT         int    `json:"nxt,omitempty"`
	OFF         int    `json:"off,omitempty"`
	PLEN        int    `json:"plen,omitempty"`
	Protocol    int    `json:"protocol,omitempty"`
	RF          int    `json:"rf,omitempty"`
	TOS         int    `json:"tos,omitempty"`
	TotalLength int    `json:"total_length,omitempty"`
	TTL         int    `json:"ttl,omitempty"`
	IPVersion   int    `json:"ip_version,omitempty"`
	DstIp       string `json:"dst_ip,omitempty"`
	SrcIP       string `json:"src_ip,omitempty"`
}
type TCPDetails struct {
	Ack                int    `json:"ack,omitempty"`
	Checksum           int    `json:"checksum,omitempty"`
	Flags              int    `json:"flags,omitempty"`
	HeaderLength       int    `json:"header_length,omitempty"`
	MSS                int    `json:"mss,omitempty"`
	OFF                int    `json:"off,omitempty"`
	Options            string `json:"options,omitempty"`
	OptionsOrder       string `json:"options_order,omitempty"`
	Seq                int    `json:"seq,omitempty"`
	Timestamp          int    `json:"timestamp,omitempty"`
	TimestampEchoReply int    `json:"timestamp_echo_reply,omitempty"`
	URP                int    `json:"urp,omitempty"`
	Window             int    `json:"window,omitempty"`
}
type TCPIPDetails struct {
	CapLen    int        `json:"cap_length,omitempty"`
	DstPort   int        `json:"dst_port,omitempty"`
	SrcPort   int        `json:"src_port,omitempty"`
	HeaderLen int        `json:"header_length,omitempty"`
	TS        []int      `json:"ts,omitempty"`
	IP        IPDetails  `json:"ip,omitempty"`
	TCP       TCPDetails `json:"tcp,omitempty"`
}

type Response struct {
	IP          string        `json:"ip"`
	HTTPVersion string        `json:"http_version"`
	Path        string        `json:"-"`
	Method      string        `json:"method"`
	UserAgent   string        `json:"user_agent,omitempty"`
	TLS         *TLSDetails   `json:"tls"`
	Http1       *Http1Details `json:"http1,omitempty"`
	Http2       *Http2Details `json:"http2,omitempty"`
	Http3       *Http3Details `json:"http3,omitempty"`
	TCPIP       TCPIPDetails  `json:"tcpip,omitempty"`
}

func (res Response) ToJson() string {
	j, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		log.Println("Error marshalling response", err)
		return ""
	}
	return string(j)
}

type SmallResponse struct {
	JA3           string `json:"ja3"`
	JA3Hash       string `json:"ja3_hash"`
	JA4           string `json:"ja4"`
	JA4_r         string `json:"ja4_r"`
	Akamai        string `json:"akamai"`
	AkamaiHash    string `json:"akamai_hash"`
	PeetPrint     string `json:"peetprint"`
	PeetPrintHash string `json:"peetprint_hash"`
	HTTPVersion   string `json:"http_version"`
}

func (res SmallResponse) ToJson() string {
	j, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		log.Println("Error marshalling response", err)
		return ""
	}
	return string(j)
}

type Priority struct {
	Weight    int `json:"weight"`
	DependsOn int `json:"depends_on"`
	Exclusive int `json:"exclusive"`
}

type GoAway struct {
	LastStreamID uint32
	ErrCode      uint32
	DebugData    []byte
}

type ParsedFrame struct {
	Type           string             `json:"frame_type,omitempty"`
	Stream         uint32             `json:"stream_id,omitempty"`
	Length         uint32             `json:"length,omitempty"`
	Payload        []byte             `json:"payload,omitempty"`
	Headers        []string           `json:"headers,omitempty"`
	Settings       []string           `json:"settings,omitempty"`
	SettingsParsed []Http2SettingPair `json:"settings_parsed,omitempty"`
	Increment      uint32             `json:"increment,omitempty"`
	Flags          []string           `json:"flags,omitempty"`
	Priority       *Priority          `json:"priority,omitempty"`
	GoAway         *GoAway            `json:"goaway,omitempty"`
}

type Config struct {
	TLSPort      string `json:"tls_port"`
	HTTPPort     string `json:"http_port"`
	CertFile     string `json:"cert_file"`
	KeyFile      string `json:"key_file"`
	Host         string `json:"host"`
	HTTPRedirect string `json:"http_redirect"`
	Device       string `json:"device"`
	CorsKey      string `json:"cors_key"`
	EnableQUIC   bool   `json:"enable_quic"`
}

func (c *Config) LoadFromFile() error {
	data, err := os.ReadFile("config.json")
	if err != nil {
		fmt.Println("No config file found: generating one", err)
		c.MakeDefault()
		return c.WriteToFile("config.json")
	}

	var tmp Config
	if err := json.Unmarshal(data, &tmp); err != nil {
		return fmt.Errorf("failed to parse config.json: %w", err)
	}

	c.Host = tmp.Host
	c.TLSPort = tmp.TLSPort
	c.HTTPPort = tmp.HTTPPort
	c.CertFile = tmp.CertFile
	c.KeyFile = tmp.KeyFile
	c.HTTPRedirect = tmp.HTTPRedirect
	c.Device = tmp.Device
	c.CorsKey = tmp.CorsKey
	c.EnableQUIC = tmp.EnableQUIC
	return nil
}

func (c *Config) WriteToFile(file string) error {
	j, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}
	if err := os.WriteFile(file, j, 0644); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}
	return nil
}

func (c *Config) MakeDefault() {
	c.Host = ""
	c.TLSPort = "443"
	c.HTTPPort = "80"
	c.CertFile = "certs/chain.pem"
	c.KeyFile = "certs/key.pem"
	c.HTTPRedirect = "https://tls.peet.ws"
	c.CorsKey = "X-CORS"
	c.EnableQUIC = true
}
