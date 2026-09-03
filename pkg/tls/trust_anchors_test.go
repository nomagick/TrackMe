package tls

import (
	"encoding/hex"
	"encoding/json"
	"testing"
)

func TestDecodeRelativeOID(t *testing.T) {
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		// draft-ietf-tls-trust-anchor-ids Section 3 worked example:
		// OID 1.3.6.1.4.1.32473.1 -> relative 32473.1 -> {81 fd 59 01}
		{"81fd5901", "32473.1", true},
		{"01", "1", true},
		{"7f", "127", true},
		{"8100", "128", true},
		{"0102030405", "1.2.3.4.5", true},
		{"", "", false},                     // empty
		{"81", "", false},                   // truncated mid-component
		{"8001", "", false},                 // non-minimal leading 0x80
		{"01800205", "", false},             // non-minimal in a later component
		{"82ffffffffffffffff7f", "", false}, // overflows 64 bits
	}
	for _, c := range cases {
		raw, err := hex.DecodeString(c.raw)
		if err != nil {
			t.Fatalf("bad test input %q: %v", c.raw, err)
		}
		got, ok := decodeRelativeOID(raw)
		if ok != c.ok || got != c.want {
			t.Errorf("decodeRelativeOID(%q) = (%q, %v), want (%q, %v)", c.raw, got, ok, c.want, c.ok)
		}
	}
}

func TestParseTrustAnchors(t *testing.T) {
	// list_length=0x0009, then {04 81fd5901}, {03 2a0301}
	got := ParseTrustAnchors("00090481fd5901032a0301")
	if len(got) != 2 {
		t.Fatalf("got %d anchors, want 2: %+v", len(got), got)
	}
	if got[0].ID != "32473.1" || got[0].Data != "gf1ZAQ==" {
		t.Errorf("anchor[0] = %+v", got[0])
	}
	if got[1].ID != "42.3.1" || got[1].Data != "KgMB" {
		t.Errorf("anchor[1] = %+v", got[1])
	}

	// An empty list is legal in a ClientHello and must serialize as [].
	empty := ParseTrustAnchors("0000")
	if len(empty) != 0 {
		t.Errorf("empty list = %+v", empty)
	}
	if b, _ := json.Marshal(empty); string(b) != "[]" {
		t.Errorf("empty list json = %s, want []", b)
	}

	// A truncated / malformed id is reported, not dropped or panicked on.
	mal := ParseTrustAnchors("00020181")
	if len(mal) != 1 || !mal[0].Malformed || mal[0].ID != "" {
		t.Errorf("malformed = %+v", mal)
	}

	// Truncated inputs must not panic or over-read.
	for _, d := range []string{"", "00", "0004", "000401", "00ff0481fd5901"} {
		ParseTrustAnchors(d)
	}
}

func TestParseClientHelloTrustAnchors(t *testing.T) {
	// Minimal TLS 1.3 ClientHello carrying only a trust_anchors extension.
	ext := "ca34" + "000b" + "00090481fd5901032a0301"
	body := "0303" +
		"00000000000000000000000000000000000000000000000000000000000000" + "00" + // random
		"00" + // session id
		"0002" + "1301" + // cipher suites
		"0100" + // compression methods
		"000f" + ext // extensions
	ch := "01" + "0000" + hex.EncodeToString([]byte{byte(len(body) / 2)}) + body

	parsed := ParseClientHello(ch)
	if len(parsed.Extensions) != 1 {
		t.Fatalf("got %d extensions, want 1", len(parsed.Extensions))
	}
	b, err := json.Marshal(parsed.Extensions[0])
	if err != nil {
		t.Fatal(err)
	}
	want := `{"id":51764,"id_hex":"0xca34","name":"trust_anchors","data":"AAkEgf1ZAQMqAwE=",` +
		`"trust_anchors":[{"id":"32473.1","data":"gf1ZAQ=="},{"id":"42.3.1","data":"KgMB"}]}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
}
