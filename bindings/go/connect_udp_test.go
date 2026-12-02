package phantom

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestConnectUDPProxyForwardsHTTP3(t *testing.T) {
	for _, leg := range []string{"h2", "h3"} {
		t.Run(leg, func(t *testing.T) {
			origin, originRoot, originDirectory := startConnectUDPOrigin(t)
			template, proxyRoot, proxyDirectory := startConnectUDPProxy(t, leg, leg == "h2")
			t.Cleanup(func() {
				if t.Failed() {
					if receipt, err := os.ReadFile(filepath.Join(proxyDirectory, "stats.json")); err == nil {
						t.Logf("CONNECT-UDP peer receipt: %s", receipt)
					}
				}
			})
			config := Config{
				Profile: profile, Protocol: "h3", Timeout: 5 * time.Second,
				AdditionalRootsDER: [][]byte{originRoot}, ProxyAdditionalRootsDER: [][]byte{proxyRoot},
			}
			route := &ConnectUDPProxy{Template: template}
			request := Request{Method: http.MethodGet, URL: origin + "/resource"}
			if leg == "h2" {
				route.Transport = ConnectUDPHTTP2
				route.Credentials = &ProxyCredentials{Username: "user", Password: "pass"}
				config.ConnectUDP = route
			} else {
				// Zero selects HTTP/3 on the proxy leg. Keep the default client direct.
				config.Protocol = "h1"
				request.ConnectUDP, request.Protocol = route, "h3"
				settings, err := NewCustomProfile(ProfileDeclaration{Base: profile, Overrides: map[string]any{
					"http3": map[string]any{"request": map[string]any{
						"extended_connect_pseudo_header_order": []string{"Method", "Protocol", "Scheme", "Authority", "Path"},
					}},
				}})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = settings.Close() })
				config.Profile, config.ProfileSettings = "", settings
			}
			client, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			checkRequestOptionsResponse(t, ctx, client, request, "h3", "via-proxy")
			wantOrigin := []connectUDPOriginRequest{{Method: http.MethodGet, Path: "/resource"}}
			if leg == "h3" {
				readConnectUDPEvents(t, ctx, client, origin, &ConnectUDPProxy{Template: template, Transport: ConnectUDPHTTP3})
				wantOrigin = append(wantOrigin,
					connectUDPOriginRequest{Method: http.MethodGet, Path: "/stream"},
					connectUDPOriginRequest{Method: http.MethodGet, Path: "/events"},
					connectUDPOriginRequest{Method: http.MethodGet, Path: "/events", LastEventID: "first"},
				)
				direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, r.Proto)
				}))
				defer direct.Close()
				checkRequestOptionsResponse(t, ctx, client, Request{Method: http.MethodGet, URL: direct.URL}, "h1", "HTTP/1.1")
			}
			var observed []connectUDPOriginRequest
			readConnectUDPReceipt(t, originDirectory, "origin.json", &observed)
			if !reflect.DeepEqual(observed, wantOrigin) {
				t.Fatalf("HTTP/3 origin requests = %+v; want %+v", observed, wantOrigin)
			}
			var stats connectUDPProxyStats
			readConnectUDPReceipt(t, proxyDirectory, "stats.json", &stats)
			if len(stats.Failures) != 0 || len(stats.Requests) == 0 {
				t.Fatalf("CONNECT-UDP relay observation: %+v", stats)
			}
			if leg == "h2" && (stats.Connections != 2 || len(stats.Requests) != 2 ||
				stats.Requests[0].Authorized || !stats.Requests[1].Authorized ||
				stats.Requests[0].Connection == stats.Requests[1].Connection) {
				t.Fatalf("HTTP/2 Basic challenge and authorized replay: %+v", stats)
			}
		})
	}
}

func readConnectUDPEvents(t *testing.T, ctx context.Context, client *Client, origin string, route *ConnectUDPProxy) {
	t.Helper()
	response, err := client.Events(ctx, Request{Method: http.MethodGet, URL: origin + "/stream", Protocol: "h3", ConnectUDP: route}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Events.Close()
	event, err := response.Events.Next()
	if err != nil || response.Protocol != "h3" || event.Data != "via-proxy" {
		t.Fatalf("Events event = %+v, protocol = %s, error = %v", event, response.Protocol, err)
	}
	if _, err := response.Events.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("Events completion: %v; want EOF", err)
	}
	source, err := client.EventSource(ctx, origin+"/events", EventSourceOptions{
		Protocol: "h3", ConnectUDP: route, Headers: []SSEHeader{LastEventID("last-event-id")},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	event, err = source.Next(ctx)
	if err != nil || source.Protocol != "h3" || event != (SSEEvent{Data: "via-proxy", ID: "first", Type: "message"}) {
		t.Fatalf("EventSource event = %+v, protocol = %s, error = %v", event, source.Protocol, err)
	}
	if _, err := source.Next(ctx); !errors.Is(err, io.EOF) || source.Reconnects() != 1 {
		t.Fatalf("EventSource reconnects=%d, completion=%v; want one reconnect and EOF", source.Reconnects(), err)
	}
}

func TestConnectUDPProxyKeepsOriginAndProxyTrustSeparate(t *testing.T) {
	origin, originRoot, originDirectory := startConnectUDPOrigin(t)
	template, proxyRoot, proxyDirectory := startConnectUDPProxy(t, "h2", false)
	for _, test := range []struct {
		name                          string
		originRoots, proxyRoots       [][]byte
		proxyRequests, originRequests int
	}{
		{"origin trust only", [][]byte{originRoot}, nil, 0, 0},
		{"proxy trust only", nil, [][]byte{proxyRoot}, 1, 0},
		{"both trusts", [][]byte{originRoot}, [][]byte{proxyRoot}, 2, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := hookClient(t, Config{
				Protocol: "h3", ConnectUDP: &ConnectUDPProxy{Template: template, Transport: ConnectUDPHTTP2},
				AdditionalRootsDER: test.originRoots, ProxyAdditionalRootsDER: test.proxyRoots,
			})
			request := Request{Method: http.MethodGet, URL: origin + "/resource"}
			if test.originRoots != nil && test.proxyRoots != nil {
				checkRequestOptionsResponse(t, context.Background(), client, request, "h3", "via-proxy")
			} else {
				response, err := client.Do(context.Background(), request)
				if response != nil {
					_ = response.Body.Close()
				}
				if kind(err) != "tls" && kind(err) != "proxy" && kind(err) != "http3" {
					t.Fatalf("missing trust error=%v, want TLS, proxy or HTTP/3 failure", err)
				}
			}
			var stats connectUDPProxyStats
			var observed []connectUDPOriginRequest
			readConnectUDPReceipt(t, proxyDirectory, "stats.json", &stats)
			readConnectUDPReceipt(t, originDirectory, "origin.json", &observed)
			if len(stats.Requests) != test.proxyRequests || len(observed) != test.originRequests {
				t.Fatalf("proxy/origin requests = %d/%d; want %d/%d", len(stats.Requests), len(observed), test.proxyRequests, test.originRequests)
			}
		})
	}
}

func TestConnectUDPProxyRejectsNonHTTP3BeforeIO(t *testing.T) {
	listen := func() *net.TCPListener {
		t.Helper()
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		return listener
	}
	proxy, origin := listen(), listen()
	template := "https://" + proxy.Addr().String() + "/.well-known/masque/udp/{target_host}/{target_port}/"
	client := hookClient(t, Config{ConnectUDP: &ConnectUDPProxy{Template: template, Transport: ConnectUDPHTTP2}})
	for _, protocol := range []string{"h1", "h2", "negotiated"} {
		t.Run(protocol, func(t *testing.T) {
			response, err := client.Do(context.Background(), Request{Method: http.MethodGet, URL: "https://" + origin.Addr().String(), Protocol: protocol})
			if response != nil {
				_ = response.Body.Close()
			}
			want := protocol
			if protocol == "negotiated" {
				want = ""
			}
			var failure *Error
			if !errors.As(err, &failure) || failure.Kind != "unsupported_route" || failure.Protocol != want {
				t.Fatalf("non-HTTP/3 route error = %v; want unsupported_route for %q", err, want)
			}
		})
	}
	for _, listener := range []*net.TCPListener{proxy, origin} {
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
