package phantom

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNewBrowserWithConfigDefaultsAndOverrides(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.Path+"|"+r.Header.Get("Sec-Fetch-Mode"))
	}
	http1Peer := httptest.NewTLSServer(http.HandlerFunc(handler))
	t.Cleanup(http1Peer.Close)
	http2Peer := requestOptionsH2Peer(t, handler)

	for _, tc := range []struct {
		name, protocol, context string
		wantProtocol, wantMode  string
		peer                    *httptest.Server
	}{
		{name: "recipe defaults", peer: http2Peer, wantProtocol: "h2", wantMode: "navigate"},
		{name: "exact protocol", peer: http1Peer, protocol: "h1", wantProtocol: "h1", wantMode: "navigate"},
		{name: "named context", peer: http2Peer, context: "fetch", wantProtocol: "h2", wantMode: "cors"},
		{name: "raw context", peer: http2Peer, context: "raw", wantProtocol: "h2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewBrowserWithConfig("chrome-154-windows", Config{
				Protocol:           tc.protocol,
				Context:            tc.context,
				BaseURL:            tc.peer.URL + "/base/",
				AdditionalRootsDER: [][]byte{tc.peer.Certificate().Raw},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := client.Close(); err != nil {
					t.Error(err)
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			request := Request{Method: http.MethodGet, URL: "item"}
			if tc.context == "fetch" {
				request.Headers = []Header{{Name: "Referer", Value: []byte(tc.peer.URL + "/page")}}
			}
			checkRequestOptionsResponse(t, ctx, client, request, tc.wantProtocol, "/base/item|"+tc.wantMode)
		})
	}
}

func TestNewBrowserWithConfigRejectsInvalidSelections(t *testing.T) {
	const selector = "chrome-154-windows"
	owner, err := NewBrowserProfile(selector)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()

	for _, tc := range []struct {
		name, selector string
		config         Config
		want           string
	}{
		{name: "named profile", selector: selector, config: Config{Profile: selector}, want: "invalid_profile_selection"},
		{name: "owned profile", selector: selector, config: Config{ProfileSettings: owner}, want: "invalid_profile_selection"},
		{name: "unknown recipe", selector: "unknown-browser-recipe", want: "unknown_profile"},
		{name: "invalid protocol", selector: selector, config: Config{Protocol: "invalid"}, want: "invalid_protocol"},
		{name: "invalid context", selector: selector, config: Config{Context: "invalid"}, want: "invalid_context"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewBrowserWithConfig(tc.selector, tc.config)
			if client != nil {
				defer client.Close()
			}
			if client != nil || kind(err) != tc.want {
				t.Fatalf("constructor returned client=%t and %v, want %q", client != nil, err, tc.want)
			}
		})
	}
	if _, err := owner.Inspect(); err != nil {
		t.Fatalf("caller-owned profile was invalidated: %v", err)
	}
}
