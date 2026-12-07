package phantom

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"unsafe"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

func TestProxyClientCertificateRejectsInvalidSelectionsBeforeNativeLoading(t *testing.T) {
	client := &Client{headerHooks: []HeaderHook{func(context.Context, *HeaderHookContext) error { return nil }}}
	client.id.Store(1)
	owner := &ClientCertificate{}
	owner.id.Store(42)
	ctx := context.Background()
	const target = "https://example.test"
	direct, http, https, socks := "", "http://proxy.test", "https://proxy.test", "socks5://proxy.test"
	for _, test := range []struct {
		name  string
		proxy *string
		cert  *ClientCertificate
		udp   *ConnectUDPProxy
		want  string
	}{
		{name: "inherited proxy", cert: owner},
		{name: "direct", proxy: &direct, cert: owner},
		{name: "plaintext", proxy: &http, cert: owner},
		{name: "SOCKS", proxy: &socks, cert: owner},
		{name: "closed certificate", proxy: &https, cert: &ClientCertificate{}, want: "client_certificate_closed"},
		{name: "CONNECT-UDP", cert: owner, udp: &ConnectUDPProxy{Template: "https://proxy.test/{target_host}/{target_port}"}, want: "conflicting_proxy_route"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var uri string
			if test.proxy != nil {
				uri = *test.proxy
			}
			want := test.want
			if want == "" {
				want = "invalid_proxy_client_certificate"
			}
			_, clientErr := New(Config{Profile: profile, Protocol: "h1", Proxy: uri, ProxyClientCertificate: test.cert, ConnectUDP: test.udp})
			_, requestErr := client.Do(ctx, Request{Method: "GET", URL: target, Proxy: test.proxy, ProxyClientCertificate: test.cert, ConnectUDP: test.udp})
			_, sourceErr := client.EventSource(ctx, target, EventSourceOptions{Protocol: "h1", Proxy: test.proxy,
				ProxyClientCertificate: test.cert, ConnectUDP: test.udp})
			_, socketErr := client.WebSocket(ctx, "wss://example.test", WebSocketOptions{Proxy: test.proxy,
				ProxyClientCertificate: test.cert, ConnectUDP: test.udp})
			routes := []SessionRoute{{Proxy: uri, ProxyClientCertificate: test.cert, ConnectUDP: test.udp}}
			_, restoreErr := client.RestoreSession(ctx, nil, [32]byte{}, routes)
			ticketErr := client.ImportSessionTickets(ctx, nil, [32]byte{}, routes)
			for operation, err := range map[string]error{"New": clientErr, "Do": requestErr,
				"EventSource": sourceErr, "WebSocket": socketErr, "RestoreSession": restoreErr, "ImportSessionTickets": ticketErr} {
				if kind(err) != want {
					t.Errorf("%s error = %v, want %s", operation, err, want)
				}
			}
		})
	}
}

func TestProxyClientCertificateColdJSONExcludesPublicHandles(t *testing.T) {
	const id uint64 = 9007199254740993
	owner := &ClientCertificate{}
	owner.id.Store(id)
	proxy := "https://proxy.test"
	config, err := configWire(Config{Profile: profile, Protocol: "h1", Proxy: proxy, ProxyClientCertificate: owner})
	if err != nil {
		t.Fatal(err)
	}
	public := SessionRoute{Proxy: proxy, ProxyClientCertificate: owner}
	private := wireSessionRoute{SessionRoute: public, ProxyClientCertificate: id}
	for _, test := range []struct {
		value any
		want  string
	}{
		{config, "9007199254740993"},
		{public, ""},
		{private, "9007199254740993"},
		{wireSessionRoute{SessionRoute: public}, ""},
	} {
		data, err := json.Marshal(test.value)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		if got := string(fields["proxy_client_certificate"]); got != test.want {
			t.Errorf("%T proxy_client_certificate = %q, want %q", test.value, got, test.want)
		}
		if string(fields["proxy"]) != `"https://proxy.test"` || fields["ProxyClientCertificate"] != nil {
			t.Errorf("%T lost the route or exposed a Go owner", test.value)
		}
	}
}

func TestProxyClientCertificateTaggedEnvelopesWithBasicSpeculativeAndHeaders(t *testing.T) {
	const id uint64 = 42
	owner := &ClientCertificate{}
	owner.id.Store(id)
	proxy := "https://proxy.test"
	basic := &ProxyCredentials{Username: "user", Password: "password"}
	headers := []ConnectHeader{ConnectAuthority("Host"), ConnectProxyAuthorization("Proxy-Authorization")}
	strategy := ConnectSpeculativeTLS
	request, err := requestOptionsWire(&Request{Proxy: &proxy, ProxyCredentials: basic, ConnectHeaders: headers,
		ConnectStrategy: strategy, ProxyClientCertificate: owner}, nil, id, 1024)
	if err != nil || request == nil || request.Flags != 449 {
		t.Fatalf("request flags or projection error: %v", err)
	}
	source, err := eventSourceOpeningValue(1, "https://example.test", EventSourceOptions{Protocol: "h1", Proxy: &proxy,
		ProxyCredentials: basic, ConnectHeaders: headers, ConnectStrategy: strategy, ProxyClientCertificate: owner})
	if err != nil || source.descriptor.Flags != 14384 {
		t.Fatalf("EventSource flags = %d, error = %v", source.descriptor.Flags, err)
	}
	socket, err := websocketOpeningValue(1, "wss://example.test", WebSocketOptions{Proxy: &proxy,
		ProxyCredentials: basic, ConnectHeaders: headers, ConnectStrategy: strategy, ProxyClientCertificate: owner})
	if err != nil || socket.route == nil || socket.route.Credentials != 449 {
		t.Fatalf("WebSocket flags or projection error: %v", err)
	}
	rows, _, err := ticketRoutes([]SessionRoute{{Proxy: proxy, ProxyCredentials: basic, ConnectHeaders: headers,
		ConnectStrategy: strategy, ProxyClientCertificate: owner}})
	if err != nil || len(rows) != 1 || rows[0].Credentials != 449 {
		t.Fatalf("ticket flags or projection error: %v", err)
	}
	for _, span := range []native.Span{request.Proxy, source.descriptor.Proxy, socket.route.Proxy, rows[0].Proxy} {
		var got proxyRouteOptions
		want := proxyRouteOptions{Proxy: proxy, ConnectHeaders: headers, ProxyClientCertificate: id}
		if err := json.Unmarshal(unsafe.Slice((*byte)(span.Pointer), span.Length), &got); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("hot envelope did not preserve headers and certificate: %v", err)
		}
	}
}

func TestProxyClientCertificateEnvelopeOmitsUnusedFieldsAndChargesActualSize(t *testing.T) {
	proxy := "https://proxy.test"
	for _, test := range []struct {
		headers []ConnectHeader
		id      uint64
		want    string
	}{
		{nil, 42, `{"proxy":"https://proxy.test","proxy_client_certificate":42}`},
		{[]ConnectHeader{ConnectAuthority("Host")}, 0, `{"proxy":"https://proxy.test","connect_headers":[{"kind":2,"name":"Host"}]}`},
	} {
		span, err := marshalProxyRouteOptions(proxy, test.headers, test.id, len(test.want))
		if err != nil || string(unsafe.Slice((*byte)(span.Pointer), span.Length)) != test.want {
			t.Fatalf("unexpected proxy envelope or error: %v", err)
		}
		if _, err := marshalProxyRouteOptions(proxy, test.headers, test.id, len(test.want)-1); kind(err) != "input_limit" {
			t.Fatalf("encoded boundary error = %v, want input_limit", err)
		}
	}
}
