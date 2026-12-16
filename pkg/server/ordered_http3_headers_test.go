package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/pagpeter/quic-go/http3"
)

// h3Request builds a request the way quic-go's server hands it over: parsed headers (repeated cookie fields
// joined with "; ") plus the field names in arrival order under http3.RawHeaderFieldsContextKey.
func h3Request(names []string, header http.Header) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://fp.example/path?q=1", nil)
	r.Header = header
	return r.WithContext(context.WithValue(r.Context(), http3.RawHeaderFieldsContextKey, names))
}

func TestOrderedHTTP3HeadersKeepsArrivalOrder(t *testing.T) {
	r := h3Request(
		[]string{":method", ":authority", ":scheme", ":path", "sec-ch-ua", "user-agent", "accept", "accept-encoding"},
		http.Header{
			"Accept-Encoding": {"gzip, br"},
			"Accept":          {"text/html"},
			"User-Agent":      {"UA"},
			"Sec-Ch-Ua":       {`"Chromium";v="154"`},
		},
	)

	want := []string{
		":method: GET",
		":authority: fp.example",
		":scheme: https",
		":path: /path?q=1",
		`sec-ch-ua: "Chromium";v="154"`,
		"user-agent: UA",
		"accept: text/html",
		"accept-encoding: gzip, br",
	}
	// Map iteration order is random: a single pass could match by luck.
	for i := 0; i < 20; i++ {
		if got := orderedHTTP3Headers(r); !reflect.DeepEqual(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

func TestOrderedHTTP3HeadersSplitsJoinedCookies(t *testing.T) {
	r := h3Request(
		[]string{":method", ":authority", ":scheme", ":path", "cookie", "accept", "cookie"},
		http.Header{
			"Cookie": {"a=b; c=d"},
			"Accept": {"*/*"},
		},
	)

	want := []string{
		":method: GET",
		":authority: fp.example",
		":scheme: https",
		":path: /path?q=1",
		"cookie: a=b",
		"accept: */*",
		"cookie: c=d",
	}
	if got := orderedHTTP3Headers(r); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestOrderedHTTP3HeadersListsUnsplittableCookiesOnce(t *testing.T) {
	// Two cookie fields, one of which already held "; ": the joined value cannot be split back unambiguously.
	r := h3Request(
		[]string{":method", ":authority", ":scheme", ":path", "cookie", "cookie"},
		http.Header{"Cookie": {"a=b; c=d; e=f"}},
	)

	want := []string{
		":method: GET",
		":authority: fp.example",
		":scheme: https",
		":path: /path?q=1",
		"cookie: a=b; c=d; e=f",
	}
	if got := orderedHTTP3Headers(r); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
