package phantom

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type httpsH2ProxyConnectionKey struct{}

type httpsH2ProxyConnection struct {
	id  uint64
	tls *tls.Conn
}

func newHTTPSH2ProxyPeer(t *testing.T, handler http.HandlerFunc, identities ...clientIdentityFixture) *httptest.Server {
	t.Helper()
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, _ := r.Context().Value(httpsH2ProxyConnectionKey{}).(httpsH2ProxyConnection)
		if r.ProtoMajor != 2 || connection.tls == nil {
			t.Errorf("proxy received %s without TLS ALPN h2", r.Proto)
			w.WriteHeader(http.StatusHTTPVersionNotSupported)
			return
		}
		state := connection.tls.ConnectionState()
		if state.NegotiatedProtocol != "h2" {
			t.Errorf("proxy selected ALPN %q; want h2", state.NegotiatedProtocol)
			w.WriteHeader(http.StatusHTTPVersionNotSupported)
			return
		}
		// Go omits Request.TLS for plaintext forwarding and classic CONNECT.
		r.TLS = &state
		handler(w, r)
	}))
	var connections atomic.Uint64
	peer.Config.ConnContext = func(ctx context.Context, connection net.Conn) context.Context {
		tlsConn, _ := connection.(*tls.Conn)
		return context.WithValue(ctx, httpsH2ProxyConnectionKey{}, httpsH2ProxyConnection{id: connections.Add(1), tls: tlsConn})
	}
	peer.EnableHTTP2 = true
	if len(identities) != 0 {
		requireClientIdentity(t, peer, identities...)
	}
	peer.StartTLS()
	t.Cleanup(peer.Close)
	return peer
}

type httpsH2ProxyWriter struct {
	writer     http.ResponseWriter
	controller *http.ResponseController
}

func (w httpsH2ProxyWriter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	if err == nil {
		err = w.controller.Flush()
	}
	return n, err
}

func relayHTTPSH2ProxyConnect(w http.ResponseWriter, r *http.Request, target string) {
	address, err := netip.ParseAddrPort(target)
	if err != nil || !address.Addr().IsLoopback() || r.Method != http.MethodConnect || r.Host != target {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	upstream, err := dialer.DialContext(r.Context(), "tcp", target)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	deadline := time.Now().Add(10 * time.Second)
	_ = upstream.SetDeadline(deadline)
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(deadline)
	w.WriteHeader(http.StatusOK)
	if err := controller.Flush(); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, r.Body)
		_ = upstream.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(httpsH2ProxyWriter{writer: w, controller: controller}, upstream)
	_ = upstream.Close()
	_ = r.Body.Close()
	<-done
}

func TestHTTPSH2ProxyForwardingAndRouteOverrides(t *testing.T) {
	var directHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		if r.URL.RequestURI() != "/resource?run=direct" || r.Proto != "HTTP/1.1" {
			t.Errorf("direct request = %s %s", r.Proto, r.URL.RequestURI())
		}
		_, _ = io.WriteString(w, "direct")
	}))
	t.Cleanup(origin.Close)
	var proxyHits atomic.Int32
	proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		if r.Method != http.MethodGet || r.Host != strings.TrimPrefix(origin.URL, "http://") ||
			r.URL.Path != "/resource" || r.URL.Query().Get("run") == "direct" {
			t.Errorf("unwanted proxy request = %s %s %s", r.Method, r.Host, r.URL.RequestURI())
		}
		_, _ = io.WriteString(w, r.URL.RequestURI())
	})
	roots := [][]byte{proxy.Certificate().Raw}
	client := hookClient(t, Config{Protocol: "h2", Proxy: proxy.URL, ProxyProtocol: ProxyHTTP2, ProxyAdditionalRootsDER: roots})
	directClient := hookClient(t, Config{ProxyAdditionalRootsDER: roots})
	empty := ""
	for _, test := range []struct {
		name     string
		client   *Client
		request  Request
		protocol string
	}{
		{"exact", client, Request{}, "h2"},
		{"negotiated", client, Request{Protocol: "negotiated"}, "h2"},
		{"direct", client, Request{Protocol: "h1", Proxy: &empty}, "h1"},
		{"explicit", directClient, Request{Protocol: "h2", Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2}, "h2"},
		{"inherited", client, Request{}, "h2"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := "/resource?run=" + test.name
			test.request.Method, test.request.URL = http.MethodGet, origin.URL+path
			body := path
			if test.name == "direct" {
				body = "direct"
			}
			checkRequestOptionsResponse(t, context.Background(), test.client, test.request, test.protocol, body)
		})
	}
	if proxyHits.Load() != 4 || directHits.Load() != 1 {
		t.Fatalf("proxy/origin request counts = %d/%d; want 4/1", proxyHits.Load(), directHits.Load())
	}
}

func TestHTTPSH2ProxyEventsCancellationKeepsConnection(t *testing.T) {
	var connection atomic.Uint64
	streamDone := make(chan struct{})
	proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
		id := r.Context().Value(httpsH2ProxyConnectionKey{}).(httpsH2ProxyConnection).id
		switch r.URL.Path {
		case "/events":
			defer close(streamDone)
			connection.Store(id)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: ready\n\n")
			if err := http.NewResponseController(w).Flush(); err == nil {
				<-r.Context().Done()
			}
		case "/after":
			if id == 0 || id != connection.Load() {
				t.Errorf("request used proxy connection %d, want %d", id, connection.Load())
			}
			_, _ = io.WriteString(w, "reused")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	client := hookClient(t, Config{Protocol: "h2", Proxy: proxy.URL, ProxyProtocol: ProxyHTTP2, ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	eventCtx, stopEvents := context.WithCancel(ctx)
	defer stopEvents()
	// Distinct proxy and target endpoints exercise forwarding without opening a tunnel.
	origin := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(origin.Close)
	request := Request{Method: http.MethodGet, URL: origin.URL + "/events", Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2}
	response, err := client.Events(eventCtx, request, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Events.Close()
	if event, err := response.Events.Next(); err != nil || event.Data != "ready" {
		t.Fatalf("event = %+v, error = %v", event, err)
	}
	stopEvents()
	if _, err := response.Events.Next(); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled event stream = %v", err)
	}
	select {
	case <-streamDone:
	case <-ctx.Done():
		t.Fatal("proxy stream did not close after cancellation")
	}
	checkRequestOptionsResponse(t, ctx, client, Request{Method: http.MethodGet, URL: origin.URL + "/after"}, "h2", "reused")
}

func TestHTTPSH2ProxyRequiresOuterALPN(t *testing.T) {
	var proxyConnections, proxyHits, originHits atomic.Int32
	h1Proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	h1Proxy.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
		proxyConnections.Add(1)
		return ctx
	}
	h1Proxy.StartTLS()
	t.Cleanup(h1Proxy.Close)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		originHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(origin.Close)
	client := hookClient(t, Config{Protocol: "h2", Proxy: h1Proxy.URL, ProxyProtocol: ProxyHTTP2,
		ProxyAdditionalRootsDER: [][]byte{h1Proxy.Certificate().Raw}})
	response, err := client.Do(context.Background(), Request{Method: http.MethodGet, URL: origin.URL})
	if response != nil {
		_ = response.Body.Close()
	}
	if (kind(err) != "proxy" && kind(err) != "tls") || proxyConnections.Load() != 1 || proxyHits.Load() != 0 || originHits.Load() != 0 {
		t.Fatalf("wrong outer ALPN: error=%v, proxy connections=%d, h1 proxy hits=%d, direct hits=%d",
			err, proxyConnections.Load(), proxyHits.Load(), originHits.Load())
	}
}

func TestHTTPSH2ProxyRejectsUnsupportedRoutesBeforeIO(t *testing.T) {
	listen := func() *net.TCPListener {
		t.Helper()
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		return listener
	}
	origin, proxy := listen(), listen()
	client := hookClient(t, Config{Proxy: "https://" + proxy.Addr().String(), ProxyProtocol: ProxyHTTP2})
	for _, test := range []struct{ scheme, protocol string }{
		{"http", "h1"},
		{"https", "h3"},
	} {
		t.Run(test.protocol, func(t *testing.T) {
			request := Request{Method: http.MethodGet, URL: test.scheme + "://" + origin.Addr().String(), Protocol: test.protocol}
			response, err := client.Do(context.Background(), request)
			if response != nil {
				_ = response.Body.Close()
			}
			var failure *Error
			if !errors.As(err, &failure) || failure.Kind != "unsupported_route" || failure.Protocol != test.protocol {
				t.Fatalf("route error = %v; want unsupported_route for %s", err, test.protocol)
			}
		})
	}
	for _, listener := range []*net.TCPListener{origin, proxy} {
		if err := listener.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if connection, err := listener.AcceptTCP(); err == nil {
			_ = connection.Close()
			t.Errorf("unsupported route connected to %s", listener.Addr())
		} else if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Error(err)
		}
	}
}

func TestHTTPSH2ProxyConnectBasicReplayAndSeparateTrust(t *testing.T) {
	const basic = "Basic dXNlcjpzZWNyZXQ="
	var originHits atomic.Int32
	origin := tlsPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Authorization") != "" {
			t.Error("proxy credentials reached the TLS origin")
		}
		_, _ = io.WriteString(w, r.Proto)
	}))
	target := strings.TrimPrefix(origin.URL, "https://")
	type attempt struct {
		connection uint64
		authorized bool
	}
	var attempts []attempt
	var mu sync.Mutex
	proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != target {
			t.Errorf("CONNECT target = %s %s", r.Method, r.Host)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		auth := r.Header.Get("Proxy-Authorization")
		connection := r.Context().Value(httpsH2ProxyConnectionKey{}).(httpsH2ProxyConnection)
		mu.Lock()
		attempts = append(attempts, attempt{connection: connection.id, authorized: auth == basic})
		mu.Unlock()
		switch auth {
		case "":
			w.Header().Set("Proxy-Authenticate", `Basic realm="loopback-h2"`)
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusProxyAuthRequired)
		case basic:
			relayHTTPSH2ProxyConnect(w, r, target)
		default:
			t.Error("wrong proxy authorization")
			w.WriteHeader(http.StatusForbidden)
		}
	})
	for _, test := range []struct {
		name                    string
		trustOrigin, trustProxy bool
		wantAttempts            int
		wantOriginHits          int32
	}{
		{"origin trust only", true, false, 0, 0},
		{"proxy trust only", false, true, 2, 0},
		{"both trusts", true, true, 2, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := Config{Proxy: proxy.URL, ProxyProtocol: ProxyHTTP2, ProxyCredentials: &ProxyCredentials{Username: "user", Password: "secret"}}
			if test.trustOrigin {
				config.AdditionalRootsDER = [][]byte{origin.Certificate().Raw}
			}
			if test.trustProxy {
				config.ProxyAdditionalRootsDER = [][]byte{proxy.Certificate().Raw}
			}
			client := hookClient(t, config)
			request := Request{Method: http.MethodGet, URL: origin.URL}
			if test.trustOrigin && test.trustProxy {
				checkRequestOptionsResponse(t, context.Background(), client, request, "h1", "HTTP/1.1")
			} else {
				response, err := client.Do(context.Background(), request)
				if response != nil {
					_ = response.Body.Close()
				}
				if kind(err) != "tls" && kind(err) != "proxy" {
					t.Errorf("missing trust error = %v; want TLS or proxy failure", err)
				}
			}
			mu.Lock()
			seen := attempts
			attempts = nil
			mu.Unlock()
			if len(seen) != test.wantAttempts || originHits.Load() != test.wantOriginHits {
				t.Fatalf("CONNECT attempts = %+v, origin hits = %d; want %d/%d", seen, originHits.Load(), test.wantAttempts, test.wantOriginHits)
			}
			// Two CONNECT requests with the same TLS connection ID use separate HTTP/2 streams.
			if len(seen) != 0 && (seen[0].authorized || !seen[1].authorized || seen[0].connection != seen[1].connection) {
				t.Fatalf("CONNECT Basic challenge and replay: %+v", seen)
			}
		})
	}
}

func TestHTTPSH2ProxyEventSourceReconnectUsesOverride(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("EventSource reached the direct origin")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(origin.Close)
	var hits atomic.Int32
	proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/events" || r.Host != strings.TrimPrefix(origin.URL, "http://") {
			t.Errorf("EventSource request = %s %s %s", r.Method, r.Host, r.URL.Path)
		}
		switch hits.Add(1) {
		case 1:
			if r.Header.Get("Last-Event-ID") != "" {
				t.Error("initial event request carried an ID")
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "id: first\nretry: 0\ndata: ready\n\n")
		case 2:
			if got := r.Header.Get("Last-Event-ID"); got != "first" {
				t.Errorf("reconnect ID = %q; want first", got)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("EventSource reconnected after 204")
			w.WriteHeader(http.StatusNoContent)
		}
	})
	client := hookClient(t, Config{ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	source, err := client.EventSource(ctx, origin.URL+"/events", EventSourceOptions{
		Protocol: "h2", Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2,
		Headers: []SSEHeader{LastEventID("last-event-id")},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	event, err := source.Next(ctx)
	if err != nil || source.Protocol != "h2" || event != (SSEEvent{Data: "ready", ID: "first", Type: "message"}) {
		t.Fatalf("event = %+v, protocol = %s, error = %v", event, source.Protocol, err)
	}
	if _, err := source.Next(ctx); !errors.Is(err, io.EOF) || hits.Load() != 2 {
		t.Fatalf("reconnect completion: %v, proxy hits = %d", err, hits.Load())
	}
}

func TestHTTPSH2ProxyCarriesCleartextH1WebSocket(t *testing.T) {
	url, done, _ := websocketPeer(t, func(_ net.Conn, peer *bufio.ReadWriter, r *http.Request) error {
		if r.Proto != "HTTP/1.1" || r.Header.Get("Proxy-Authorization") != "" {
			return fmt.Errorf("unexpected inner WebSocket request: %s", r.Proto)
		}
		if err := writeWebSocketFrame(peer, 1, true, []byte("route")); err != nil {
			return err
		}
		return peer.Flush()
	})
	var tunnels atomic.Int32
	proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
		tunnels.Add(1)
		relayHTTPSH2ProxyConnect(w, r, strings.TrimPrefix(url, "ws://"))
	})
	client := hookClient(t, Config{ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw}})
	websocketRouteOpening(t, client, url, WebSocketOptions{Protocol: "h1", Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2})
	awaitWebSocketPeer(t, done)
	if tunnels.Load() != 1 {
		t.Fatalf("WebSocket tunnels = %d; want one", tunnels.Load())
	}
}
