package phantom

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

func TestConnectHeadersRejectInvalidShapeBeforeNativeLoading(t *testing.T) {
	proxy, direct, socks := "http://proxy.test", "", "socks5://proxy.test"
	host := ConnectAuthority("hOsT")
	auth := ConnectProxyAuthorization("Proxy-Authorization")
	literalAuth := ConnectField(Header{Name: "Proxy-Authorization", Value: []byte("token")})
	client := &Client{headerHooks: []HeaderHook{func(context.Context, *HeaderHookContext) error { return nil }}}
	client.id.Store(1)
	for _, test := range []struct {
		name   string
		proxy  *string
		fields []ConnectHeader
		basic  *ProxyCredentials
		udp    *ConnectUDPProxy
		want   string
	}{
		{name: "empty", proxy: &proxy, fields: []ConnectHeader{}},
		{name: "too many rows", proxy: &proxy, fields: make([]ConnectHeader, 101)},
		{name: "duplicate authority", proxy: &proxy, fields: []ConnectHeader{host, host}},
		{name: "incorrect authority slot name", proxy: &proxy, fields: []ConnectHeader{ConnectAuthority("X-Host")}},
		{name: "slot with a value", proxy: &proxy, fields: []ConnectHeader{{Kind: connectAuthorityKind, Name: "Host", Value: []byte("x")}}},
		{name: "literal host", proxy: &proxy, fields: []ConnectHeader{host, ConnectField(Header{Name: "host"})}},
		{name: "literal framing", proxy: &proxy, fields: []ConnectHeader{host, ConnectField(Header{Name: "Content-Length"})}},
		{name: "invalid literal", proxy: &proxy, fields: []ConnectHeader{host, ConnectField(Header{Name: "X-Test", Value: []byte("a\nb")})}},
		{name: "missing authorization", proxy: &proxy, fields: []ConnectHeader{host}, basic: &ProxyCredentials{}},
		{name: "authorization without credentials", proxy: &proxy, fields: []ConnectHeader{host, auth}},
		{name: "literal with generated credentials", proxy: &proxy, fields: []ConnectHeader{host, auth, literalAuth}, basic: &ProxyCredentials{}},
		{name: "missing explicit route", fields: []ConnectHeader{host}},
		{name: "direct", proxy: &direct, fields: []ConnectHeader{host}},
		{name: "SOCKS", proxy: &socks, fields: []ConnectHeader{host}},
		{name: "CONNECT-UDP", fields: []ConnectHeader{host}, udp: &ConnectUDPProxy{Template: "https://proxy.test/{target_host}/{target_port}"}, want: "conflicting_proxy_route"},
	} {
		t.Run(test.name, func(t *testing.T) {
			want := test.want
			if want == "" {
				want = "invalid_connect_headers"
			}
			_, err := client.Do(context.Background(), Request{Method: "GET", URL: "https://example.test", Proxy: test.proxy,
				ProxyCredentials: test.basic, ConnectHeaders: test.fields, ConnectUDP: test.udp})
			if kind(err) != want {
				t.Fatalf("error = %v, want %s", err, want)
			}
		})
	}
	if _, err := validateConnectHeaders([]ConnectHeader{host, literalAuth}, &proxy, false); err != nil {
		t.Fatalf("literal authorization without generated credentials: %v", err)
	}
}

func TestConnectHeadersColdAndHotProjections(t *testing.T) {
	proxy := "https://proxy.test/?q=a&exact=b"
	fields := []ConnectHeader{
		ConnectField(Header{Name: "X-First&", Value: []byte{0xff}, Sensitive: true}),
		ConnectAuthority("hOST"), ConnectProxyAuthorization("proxy-Authorization"),
	}
	digest := &ProxyDigestCredentials{Username: "user", Password: "password"}
	if _, err := validateConnectHeaders(fields, &proxy, true); err != nil {
		t.Fatal(err)
	}
	config, err := configWire(Config{Profile: profile, Protocol: "h1", Proxy: proxy, ProxyDigestCredentials: digest, ConnectHeaders: fields})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{config, SessionRoute{Proxy: proxy, ProxyDigestCredentials: digest, ConnectHeaders: fields}} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var route proxyRouteOptions
		if err := json.Unmarshal(data, &route); err != nil || !reflect.DeepEqual(route, proxyRouteOptions{Proxy: proxy, ConnectHeaders: fields}) {
			t.Fatalf("cold JSON %T did not preserve rows: %v", value, err)
		}
	}
	request, err := requestOptionsWire(&Request{Proxy: &proxy, ProxyProtocol: ProxyHTTP2, ProxyDigestCredentials: digest, ConnectHeaders: fields}, nil, 0, 1024)
	if err != nil || request == nil || request.Flags != 89 {
		t.Fatalf("request flags or projection error: %v", err)
	}
	source, err := eventSourceOpeningValue(1, "https://example.test", EventSourceOptions{Protocol: "h1", Proxy: &proxy,
		ProxyProtocol: ProxyHTTP2, ProxyDigestCredentials: digest, ConnectHeaders: fields})
	if err != nil || source.descriptor.Flags != 2672 {
		t.Fatalf("EventSource flags = %d, error = %v", source.descriptor.Flags, err)
	}
	socket, err := websocketOpeningValue(1, "wss://example.test", WebSocketOptions{Proxy: &proxy,
		ProxyProtocol: ProxyHTTP2, ProxyDigestCredentials: digest, ConnectHeaders: fields})
	if err != nil || socket.route == nil || socket.route.Credentials != 83 {
		t.Fatalf("WebSocket flags or projection error: %v", err)
	}
	rows, _, err := ticketRoutes([]SessionRoute{{Proxy: proxy, ProxyProtocol: ProxyHTTP2, ProxyDigestCredentials: digest, ConnectHeaders: fields}})
	if err != nil || len(rows) != 1 || rows[0].Credentials != 83 {
		t.Fatalf("ticket flags or projection error: %v", err)
	}
	for _, span := range []native.Span{request.Proxy, source.descriptor.Proxy, socket.route.Proxy, rows[0].Proxy} {
		var route proxyRouteOptions
		if err := json.Unmarshal(unsafe.Slice((*byte)(span.Pointer), span.Length), &route); err != nil ||
			!reflect.DeepEqual(route, proxyRouteOptions{Proxy: proxy, ConnectHeaders: fields}) {
			t.Fatalf("hot envelope did not preserve rows: %v", err)
		}
	}
}

func TestConnectHeadersChargeActualEnvelopeBytes(t *testing.T) {
	proxy := "http://proxy.test"
	fields := []ConnectHeader{ConnectAuthority("Host"), ConnectField(Header{Name: "X-Test", Value: []byte(strings.Repeat("z", 32*1024))})}
	span, err := marshalProxyRouteOptions(proxy, fields, 0, maxRequestText)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := marshalProxyRouteOptions(proxy, fields, 0, int(span.Length)); err != nil {
		t.Fatalf("exact boundary: %v", err)
	}
	if _, err := marshalProxyRouteOptions(proxy, fields, 0, int(span.Length)-1); kind(err) != "input_limit" {
		t.Fatalf("encoded boundary error = %v, want input_limit", err)
	}
	// Two raw lists fit but their encoded envelopes exceed the shared bound.
	fields[1].Value = fields[1].Value[:30*1024]
	if _, _, err := ticketRoutes([]SessionRoute{{Proxy: proxy, ConnectHeaders: fields}, {Proxy: proxy, ConnectHeaders: fields}}); kind(err) != "input_limit" {
		t.Fatalf("aggregate ticket error = %v, want input_limit", err)
	}
}
