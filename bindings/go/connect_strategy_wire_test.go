package phantom

import (
	"context"
	"encoding/json"
	"testing"
)

func TestConnectStrategyRejectsInvalidSelectionsBeforeNativeLoading(t *testing.T) {
	client := &Client{headerHooks: []HeaderHook{func(context.Context, *HeaderHookContext) error { return nil }}}
	client.id.Store(1)
	ctx := context.Background()
	const target = "https://example.test"
	https, direct, socks := "https://proxy.test", "", "socks5://proxy.test"
	for _, test := range []struct {
		name     string
		proxy    *string
		protocol ProxyProtocol
		strategy ConnectStrategy
		digest   *ProxyDigestCredentials
		udp      *ConnectUDPProxy
		want     string
	}{
		{name: "unknown", proxy: &https, strategy: "unknown"},
		{name: "inherited proxy", strategy: ConnectSpeculativeTLS},
		{name: "direct", proxy: &direct, strategy: ConnectSpeculativeTLS},
		{name: "SOCKS", proxy: &socks, strategy: ConnectSpeculativeTLS},
		{name: "HTTP/2 proxy", proxy: &https, protocol: ProxyHTTP2, strategy: ConnectSpeculativeTLS},
		{name: "Digest", proxy: &https, strategy: ConnectSpeculativeTLS, digest: &ProxyDigestCredentials{}},
		{name: "CONNECT-UDP", strategy: ConnectSpeculativeTLS, udp: &ConnectUDPProxy{Template: "https://proxy.test/{target_host}/{target_port}"}, want: "conflicting_proxy_route"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var uri string
			if test.proxy != nil {
				uri = *test.proxy
			}
			want := test.want
			if want == "" {
				want = "invalid_connect_strategy"
			}
			_, clientErr := New(Config{Profile: profile, Protocol: "h1", Proxy: uri, ProxyProtocol: test.protocol,
				ConnectStrategy: test.strategy, ProxyDigestCredentials: test.digest, ConnectUDP: test.udp})
			_, requestErr := client.Do(ctx, Request{Method: "GET", URL: target, Proxy: test.proxy, ProxyProtocol: test.protocol,
				ConnectStrategy: test.strategy, ProxyDigestCredentials: test.digest, ConnectUDP: test.udp})
			_, sourceErr := client.EventSource(ctx, target, EventSourceOptions{Protocol: "h1", Proxy: test.proxy, ProxyProtocol: test.protocol,
				ConnectStrategy: test.strategy, ProxyDigestCredentials: test.digest, ConnectUDP: test.udp})
			_, socketErr := client.WebSocket(ctx, "wss://example.test", WebSocketOptions{Proxy: test.proxy, ProxyProtocol: test.protocol,
				ConnectStrategy: test.strategy, ProxyDigestCredentials: test.digest, ConnectUDP: test.udp})
			routes := []SessionRoute{{Proxy: uri, ProxyProtocol: test.protocol, ConnectStrategy: test.strategy, ProxyDigestCredentials: test.digest, ConnectUDP: test.udp}}
			_, restoreErr := client.RestoreSession(ctx, nil, [32]byte{}, routes)
			ticketErr := client.ImportSessionTickets(ctx, nil, [32]byte{}, routes)
			for operation, err := range map[string]error{"New": clientErr, "Do": requestErr, "EventSource": sourceErr,
				"WebSocket": socketErr, "RestoreSession": restoreErr, "ImportSessionTickets": ticketErr} {
				if kind(err) != want {
					t.Errorf("%s error = %v, want %s", operation, err, want)
				}
			}
		})
	}
}

func TestConnectStrategyWireSelectionWithBasicAndCustomHeaders(t *testing.T) {
	proxy := "https://proxy.test"
	basic := &ProxyCredentials{Username: "user", Password: "password"}
	fields := []ConnectHeader{ConnectAuthority("Host"), ConnectProxyAuthorization("Proxy-Authorization")}
	for _, test := range []struct {
		strategy                              ConnectStrategy
		wantJSON                              string
		requestFlags, sourceFlags, routeFlags uint64
	}{
		{ConnectSequential, "", 65, 2096, 65},
		{ConnectSpeculativeTLS, `"speculative_tls"`, 193, 6192, 193},
	} {
		config, err := configWire(Config{Profile: profile, Protocol: "h1", Proxy: proxy, ProxyCredentials: basic,
			ConnectHeaders: fields, ConnectStrategy: test.strategy})
		if err != nil {
			t.Fatal(err)
		}
		route := SessionRoute{Proxy: proxy, ProxyCredentials: basic, ConnectHeaders: fields, ConnectStrategy: test.strategy}
		for _, value := range []any{config, route} {
			data, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			if got := string(fields["connect_strategy"]); got != test.wantJSON {
				t.Errorf("%T connect_strategy = %q, want %q", value, got, test.wantJSON)
			}
		}
		request, err := requestOptionsWire(&Request{Proxy: &proxy, ProxyCredentials: basic, ConnectHeaders: fields, ConnectStrategy: test.strategy}, nil, 0, 1024)
		if err != nil || request == nil || request.Flags != test.requestFlags {
			t.Errorf("request selector %q: want flags %d, error = %v", test.strategy, test.requestFlags, err)
		}
		source, err := eventSourceOpeningValue(1, "https://example.test", EventSourceOptions{Protocol: "h1", Proxy: &proxy,
			ProxyCredentials: basic, ConnectHeaders: fields, ConnectStrategy: test.strategy})
		if err != nil || source.descriptor.Flags != test.sourceFlags {
			t.Errorf("EventSource flags = %d, want %d, error = %v", source.descriptor.Flags, test.sourceFlags, err)
		}
		socket, err := websocketOpeningValue(1, "wss://example.test", WebSocketOptions{Proxy: &proxy,
			ProxyCredentials: basic, ConnectHeaders: fields, ConnectStrategy: test.strategy})
		if err != nil || socket.route == nil || socket.route.Credentials != test.routeFlags {
			t.Errorf("WebSocket selector %q: want route flags %d, error = %v", test.strategy, test.routeFlags, err)
		}
		routes, capabilities, err := ticketRoutes([]SessionRoute{route})
		if err != nil || len(routes) != 1 || routes[0].Credentials != test.routeFlags {
			t.Errorf("ticket selector %q: want route flags %d, error = %v", test.strategy, test.routeFlags, err)
		}
		if (capabilities&proxyStrategyCapability != 0) != (test.strategy == ConnectSpeculativeTLS) {
			t.Errorf("ticket capabilities = %b for strategy %q", capabilities, test.strategy)
		}
	}
}
