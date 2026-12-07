package phantom

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

func TestProxyDigestRejectsInvalidSelectionsBeforeNativeLoading(t *testing.T) {
	client := &Client{headerHooks: []HeaderHook{func(context.Context, *HeaderHookContext) error { return nil }}}
	client.id.Store(1)
	ctx := context.Background()
	const target = "http://example.test/"
	proxy, socks, upper, direct := "https://proxy.test/", "socks5://proxy.test/", "HTTP://proxy.test/", ""
	digest := &ProxyDigestCredentials{}
	for _, test := range []struct {
		name  string
		proxy *string
		basic *ProxyCredentials
		udp   *ConnectUDPProxy
		want  string
	}{
		{name: "missing proxy", want: "invalid_proxy_credentials"},
		{name: "direct", proxy: &direct, want: "invalid_proxy_credentials"},
		{name: "SOCKS proxy", proxy: &socks, want: "invalid_proxy_credentials"},
		{name: "uppercase scheme", proxy: &upper, want: "invalid_proxy_credentials"},
		{name: "Basic alongside Digest", proxy: &proxy, basic: &ProxyCredentials{}, want: "invalid_proxy_credentials"},
		{name: "CONNECT-UDP alongside Digest", udp: &ConnectUDPProxy{Template: "https://proxy.test/{target_host}/{target_port}"}, want: "conflicting_proxy_route"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var uri string
			if test.proxy != nil {
				uri = *test.proxy
			}
			_, configErr := New(Config{Profile: profile, Protocol: "h1", Proxy: uri,
				ProxyCredentials: test.basic, ProxyDigestCredentials: digest, ConnectUDP: test.udp})
			_, requestErr := client.Do(ctx, Request{Method: "GET", URL: target, Proxy: test.proxy,
				ProxyCredentials: test.basic, ProxyDigestCredentials: digest, ConnectUDP: test.udp})
			_, sourceErr := client.EventSource(ctx, target, EventSourceOptions{Protocol: "h1", Proxy: test.proxy,
				ProxyCredentials: test.basic, ProxyDigestCredentials: digest, ConnectUDP: test.udp})
			_, socketErr := client.WebSocket(ctx, "ws://example.test/", WebSocketOptions{Proxy: test.proxy,
				ProxyCredentials: test.basic, ProxyDigestCredentials: digest, ConnectUDP: test.udp})
			routes := []SessionRoute{{Proxy: uri, ProxyCredentials: test.basic, ProxyDigestCredentials: digest, ConnectUDP: test.udp}}
			_, restoreErr := client.RestoreSession(ctx, nil, [32]byte{}, routes)
			ticketErr := client.ImportSessionTickets(ctx, nil, [32]byte{}, routes)
			for operation, err := range map[string]error{"New": configErr, "Do": requestErr,
				"EventSource": sourceErr, "WebSocket": socketErr, "RestoreSession": restoreErr, "ImportSessionTickets": ticketErr} {
				if kind(err) != test.want {
					t.Errorf("%s error = %v, want %s", operation, err, test.want)
				}
			}
		})
	}
}

func TestProxyDigestTypedFlagsAndCredentialSpans(t *testing.T) {
	for _, test := range []struct {
		proxy                string
		protocol             ProxyProtocol
		legacy               bool
		request, source, row uint64
	}{
		{"http://proxy.test", "", false, 17, 560, 17},
		{"http://proxy.test", "", true, 49, 1584, 49},
		{"https://proxy.test", ProxyHTTP2, false, 25, 624, 19},
		{"https://proxy.test", ProxyHTTP2, true, 57, 1648, 51},
	} {
		digest := &ProxyDigestCredentials{Username: "user", Password: "password", AllowLegacyMD5: test.legacy}
		request, err := requestOptionsWire(&Request{Proxy: &test.proxy, ProxyProtocol: test.protocol, ProxyDigestCredentials: digest}, nil, 0, 1024)
		if err != nil || request == nil || request.Flags != test.request || request.Username.Length != 4 || request.Password.Length != 8 {
			t.Errorf("request with H2 %t and legacy %t: want flags %d and credential spans, error = %v", test.protocol == ProxyHTTP2, test.legacy, test.request, err)
		}
		source, err := eventSourceOpeningValue(1, "http://example.test/", EventSourceOptions{
			Protocol: "h1", Proxy: &test.proxy, ProxyProtocol: test.protocol, ProxyDigestCredentials: digest,
		})
		if err != nil || source.descriptor.Flags != test.source || source.descriptor.Username.Length != 4 || source.descriptor.Password.Length != 8 {
			t.Errorf("EventSource flags = %d, want %d and credential spans, error = %v", source.descriptor.Flags, test.source, err)
		}
		socket, err := websocketOpeningValue(1, "ws://example.test/", WebSocketOptions{Proxy: &test.proxy, ProxyProtocol: test.protocol, ProxyDigestCredentials: digest})
		if err != nil || socket.route == nil || socket.route.Credentials != test.row || socket.route.Username.Length != 4 || socket.route.Password.Length != 8 {
			t.Errorf("WebSocket with H2 %t and legacy %t: want flags %d and credential spans, error = %v", test.protocol == ProxyHTTP2, test.legacy, test.row, err)
		}
		routes, _, err := ticketRoutes([]SessionRoute{{Proxy: test.proxy, ProxyProtocol: test.protocol, ProxyDigestCredentials: digest}})
		if err != nil || len(routes) != 1 || routes[0].Credentials != test.row || routes[0].Username.Length != 4 || routes[0].Password.Length != 8 {
			t.Errorf("ticket route with H2 %t and legacy %t: want flags %d and credential spans, error = %v", test.protocol == ProxyHTTP2, test.legacy, test.row, err)
		} else if routes[0].Credentials&native.RouteConnectUDPMask != 0 {
			t.Error("Digest ticket route overlaps CONNECT-UDP flags")
		}
	}
}

func TestProxyDigestJSONLimitsAndRedaction(t *testing.T) {
	const proxy = "http://proxy.test"
	for _, test := range []struct {
		credentials *ProxyDigestCredentials
		want        string
	}{
		{nil, ""},
		{&ProxyDigestCredentials{Username: "user", Password: "password"}, `{"username":"user","password":"password"}`},
		{&ProxyDigestCredentials{Username: "user", Password: "password", AllowLegacyMD5: true}, `{"username":"user","password":"password","allow_legacy_md5":true}`},
	} {
		wire, err := configWire(Config{Profile: profile, Protocol: "h1", Proxy: proxy, ProxyDigestCredentials: test.credentials})
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range []any{wire, SessionRoute{Proxy: proxy, ProxyDigestCredentials: test.credentials}} {
			data, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			if string(fields["proxy_digest_credentials"]) != test.want || fields["proxy_credentials"] != nil {
				t.Errorf("%T encoded unexpected credential fields", value)
			}
		}
		if test.credentials != nil && fmt.Sprintf("%+v %#v", test.credentials, test.credentials) != "[redacted] [redacted]" {
			t.Error("Digest credentials were not redacted in formatted output")
		}
	}
	digest := &ProxyDigestCredentials{Username: strings.Repeat("a", 32*1024), Password: strings.Repeat("b", 32*1024)}
	uri := proxy
	_, configErr := configWire(Config{Profile: profile, Protocol: "h1", Proxy: uri, ProxyDigestCredentials: digest})
	_, requestErr := requestOptionsWire(&Request{Proxy: &uri, ProxyDigestCredentials: digest}, nil, 0, 64*1024)
	_, sourceErr := eventSourceOpeningValue(1, "http://example.test/", EventSourceOptions{Protocol: "h1", Proxy: &uri, ProxyDigestCredentials: digest})
	_, socketErr := websocketOpeningValue(1, "ws://example.test/", WebSocketOptions{Proxy: &uri, ProxyDigestCredentials: digest})
	client := &Client{}
	client.id.Store(1)
	routes := []SessionRoute{{Proxy: uri, ProxyDigestCredentials: digest}}
	_, restoreErr := client.RestoreSession(context.Background(), nil, [32]byte{}, routes)
	ticketErr := client.ImportSessionTickets(context.Background(), nil, [32]byte{}, routes)
	for operation, err := range map[string]error{"New": configErr, "Do": requestErr,
		"EventSource": sourceErr, "WebSocket": socketErr, "RestoreSession": restoreErr, "ImportSessionTickets": ticketErr} {
		if kind(err) != "input_limit" {
			t.Errorf("%s error = %v, want input_limit", operation, err)
		}
	}
}
