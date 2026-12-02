package phantom

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func requestOptionsH2Peer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	peer := httptest.NewUnstartedServer(handler)
	peer.EnableHTTP2 = true
	peer.StartTLS()
	t.Cleanup(peer.Close)
	return peer
}

func checkRequestOptionsResponse(t *testing.T, ctx context.Context, client *Client, request Request, protocol, body string) {
	t.Helper()
	response, err := client.Do(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	data, err := response.Body.ReadAll(len(body))
	if err != nil || response.Status != http.StatusOK || response.Protocol != protocol || string(data) != body {
		t.Fatalf("response status=%d protocol=%s body=%q error=%v; want 200 %s %q", response.Status, response.Protocol, data, err, protocol, body)
	}
}

func TestRequestProtocolOverridesPreserveClientDefault(t *testing.T) {
	protocolEcho := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	})
	http1 := httptest.NewTLSServer(protocolEcho)
	t.Cleanup(http1.Close)
	http2 := requestOptionsH2Peer(t, protocolEcho)
	type protocolCase struct{ name, override, protocol, wire string }
	for _, defaults := range []struct {
		protocol string
		tests    []protocolCase
	}{
		{"h1", []protocolCase{
			{"initial default", "", "h1", "HTTP/1.1"},
			{"exact h2", "h2", "h2", "HTTP/2.0"},
			{"negotiated", "negotiated", "h2", "HTTP/2.0"},
			{"retained default", "", "h1", "HTTP/1.1"},
		}},
		{"h2", []protocolCase{
			{"exact h1", "h1", "h1", "HTTP/1.1"},
			{"retained default", "", "h2", "HTTP/2.0"},
		}},
	} {
		t.Run(defaults.protocol, func(t *testing.T) {
			client := hookClient(t, Config{Protocol: defaults.protocol, AdditionalRootsDER: [][]byte{http1.Certificate().Raw, http2.Certificate().Raw}})
			for _, test := range defaults.tests {
				t.Run(test.name, func(t *testing.T) {
					target := http2.URL
					if test.protocol == "h1" {
						target = http1.URL
					}
					request := Request{Method: http.MethodGet, URL: target, Protocol: test.override}
					checkRequestOptionsResponse(t, context.Background(), client, request, test.protocol, test.wire)
				})
			}
		})
	}
}

func TestRequestProxyOverridesIsolateRoutesAndCredentials(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy credentials reached the direct origin")
		}
		_, _ = io.WriteString(w, "direct")
	}))
	t.Cleanup(origin.Close)
	target := origin.URL + "/request"
	var defaultHits, authenticatedHits atomic.Int32
	defaultProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defaultHits.Add(1)
		if r.RequestURI != target || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("default proxy got the wrong target or inherited override credentials")
		}
		_, _ = io.WriteString(w, "default")
	}))
	t.Cleanup(defaultProxy.Close)
	credentials := &ProxyCredentials{Username: "request-user", Password: "request-secret"}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials.Username+":"+credentials.Password))
	authProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI != target {
			t.Error("override proxy got the wrong target")
		}
		provided := r.Header.Get("Proxy-Authorization")
		if provided == "" {
			w.Header().Set("Proxy-Authenticate", `Basic realm="request-override"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		if provided != wantAuth {
			t.Error("override proxy got the wrong credentials")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		authenticatedHits.Add(1)
		_, _ = io.WriteString(w, "authenticated")
	}))
	t.Cleanup(authProxy.Close)
	client := hookClient(t, Config{Proxy: defaultProxy.URL})
	direct := ""
	for _, test := range []struct {
		name        string
		proxy       *string
		credentials *ProxyCredentials
		body        string
	}{
		{"inherit", nil, nil, "default"},
		{"direct", &direct, nil, "direct"},
		{"authenticated override", &authProxy.URL, credentials, "authenticated"},
		{"inherit after overrides", nil, nil, "default"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := Request{Method: http.MethodGet, URL: target, Proxy: test.proxy, ProxyCredentials: test.credentials}
			checkRequestOptionsResponse(t, context.Background(), client, request, "h1", test.body)
		})
	}
	if defaultHits.Load() != 2 || authenticatedHits.Load() != 1 {
		t.Fatalf("default proxy hits = %d and authenticated override hits = %d; want 2 and 1", defaultHits.Load(), authenticatedHits.Load())
	}
}

func TestInvalidRequestOverridesAvoidWireIO(t *testing.T) {
	var connections atomic.Int32
	newPeer := func() *httptest.Server {
		peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		peer.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				connections.Add(1)
			}
		}
		peer.Start()
		t.Cleanup(peer.Close)
		return peer
	}
	origin, proxy := newPeer(), newPeer()
	client := hookClient(t, Config{Proxy: proxy.URL})
	credentials := &ProxyCredentials{Username: "override", Password: "secret"}
	direct, malformed := "", "http://"
	for _, test := range []struct {
		name    string
		request Request
		kind    string
	}{
		{"unknown protocol", Request{Protocol: "quic"}, "invalid_protocol"},
		{"credentials for inherited route", Request{ProxyCredentials: credentials}, "invalid_proxy_credentials"},
		{"credentials for direct route", Request{Proxy: &direct, ProxyCredentials: credentials}, "invalid_proxy_credentials"},
		{"malformed proxy", Request{Proxy: &malformed}, "invalid_http_proxy"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := test.request
			source := &ownedUpload{Reader: strings.NewReader("unread")}
			request.Method, request.URL, request.Upload = http.MethodPost, origin.URL, source
			response, err := client.Do(context.Background(), request)
			if response != nil {
				_ = response.Body.Close()
			}
			if kind(err) != test.kind || source.closes.Load() != 1 || source.bytes.Load() != 0 {
				t.Fatalf("request error=%v upload closes=%d bytes=%d; want %s and an unread, closed upload", err, source.closes.Load(), source.bytes.Load(), test.kind)
			}
		})
	}
	t.Run("HTTP/3 through HTTP proxy", func(t *testing.T) {
		response, err := client.Do(context.Background(), Request{Method: http.MethodGet, URL: origin.URL, Protocol: "h3", Proxy: &proxy.URL})
		if response != nil {
			_ = response.Body.Close()
		}
		var failure *Error
		if !errors.As(err, &failure) || failure.Kind != "unsupported_route" || failure.Protocol != "h3" {
			t.Fatalf("invalid route: %v; want unsupported_route for h3", err)
		}
	})
	if connections.Load() != 0 {
		t.Fatalf("invalid requests opened %d origin or proxy connections", connections.Load())
	}
}

func TestEventRequestOverridesSurviveHooksAndRedirect(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(proxy.Close)
	var originHits atomic.Int32
	peer := requestOptionsH2Peer(t, func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		if r.ProtoMajor != 2 || (r.URL.Path != "/plain" && r.Header.Get("X-Override") != "ready") {
			t.Errorf("event wire protocol=%s path=%s override=%q", r.Proto, r.URL.Path, r.Header.Get("X-Override"))
		}
		switch r.URL.Path {
		case "/start":
			w.Header().Set("Location", "/final")
			w.WriteHeader(http.StatusFound)
			return
		case "/plain", "/final":
		default:
			t.Errorf("unexpected event path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: routed\n\n")
	})
	client := hookClient(t, Config{Proxy: proxy.URL, AdditionalRootsDER: [][]byte{peer.Certificate().Raw}})
	direct := ""
	var phases []string
	plain := Request{Method: http.MethodGet, URL: peer.URL + "/plain", Protocol: "h2", Proxy: &direct}
	hooked := plain
	hooked.URL = peer.URL + "/start"
	hooked.HeaderHooks = []HeaderHook{func(_ context.Context, h *HeaderHookContext) error {
		phases = append(phases, "header")
		return h.Set(Header{Name: "x-override", Value: []byte("ready")})
	}}
	hooked.RedirectPolicy = &RedirectPolicy{MaximumHops: 1, Callback: func(_ context.Context, hop RedirectAttempt) (RedirectDecision, error) {
		phases = append(phases, "redirect")
		if hop.ToURL != peer.URL+"/final" {
			return RedirectStop, errors.New("unexpected event redirect")
		}
		return RedirectFollow, nil
	}}
	hooked.RequestHooks = RequestHooks{
		OnRequest: func(context.Context, RequestHookContext) error {
			phases = append(phases, "request")
			return nil
		},
		OnResponse: func(_ context.Context, head ResponseHookContext) error {
			phases = append(phases, "response")
			if head.Protocol() != "h2" || head.RedirectsFollowed() != 1 {
				return errors.New("event hook lost the overridden protocol or redirect")
			}
			return nil
		},
	}
	for _, test := range []struct {
		name      string
		request   Request
		redirects uint64
	}{
		{"plain", plain, 0},
		{"with hooks", hooked, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			response, err := client.Events(context.Background(), test.request, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Events.Close()
			if response.Protocol != "h2" || response.RedirectsFollowed != test.redirects {
				t.Fatalf("event head: protocol=%s redirects=%d; want h2 and %d redirects", response.Protocol, response.RedirectsFollowed, test.redirects)
			}
			if event, err := response.Events.Next(); err != nil || event.Data != "routed" {
				t.Fatalf("event = %+v, %v; want routed data", event, err)
			}
			if _, err := response.Events.Next(); !errors.Is(err, io.EOF) {
				t.Fatalf("event stream completion: %v; want EOF", err)
			}
		})
	}
	if proxyHits.Load() != 0 || originHits.Load() != 3 || !slices.Equal(phases, []string{"request", "header", "redirect", "response"}) {
		t.Fatalf("proxy hits = %d, origin hits = %d, callback phases = %v", proxyHits.Load(), originHits.Load(), phases)
	}
}
