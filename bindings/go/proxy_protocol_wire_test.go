package phantom

import (
	"context"
	"encoding/json"
	"testing"
)

func TestProxyProtocolRejectsInvalidSelectionBeforeNativeLoading(t *testing.T) {
	client := &Client{headerHooks: []HeaderHook{func(context.Context, *HeaderHookContext) error { return nil }}}
	client.id.Store(1)
	ctx := context.Background()
	const target = "http://example.test/"
	https := "https://proxy.test"
	direct := ""
	plaintext := "http://proxy.test"
	upper := "HTTPS://proxy.test"
	for _, test := range []struct {
		name     string
		protocol ProxyProtocol
		proxy    *string
	}{
		{"unknown selector", "h1", &https},
		{"inherited route", ProxyHTTP2, nil},
		{"direct route", ProxyHTTP2, &direct},
		{"HTTP proxy", ProxyHTTP2, &plaintext},
		{"uppercase scheme", ProxyHTTP2, &upper},
	} {
		t.Run(test.name, func(t *testing.T) {
			var proxy string
			if test.proxy != nil {
				proxy = *test.proxy
			}
			_, configErr := New(Config{Profile: profile, Protocol: "h1", Proxy: proxy, ProxyProtocol: test.protocol})
			_, requestErr := client.Do(ctx, Request{Method: "GET", URL: target, Proxy: test.proxy, ProxyProtocol: test.protocol})
			_, sourceErr := client.EventSource(ctx, target, EventSourceOptions{Protocol: "h1", Proxy: test.proxy, ProxyProtocol: test.protocol})
			_, socketErr := client.WebSocket(ctx, "ws://example.test/", WebSocketOptions{Protocol: "h1", Proxy: test.proxy, ProxyProtocol: test.protocol})
			routes := []SessionRoute{{}, {Proxy: proxy, ProxyProtocol: test.protocol}}
			_, restoreErr := client.RestoreSession(ctx, nil, [32]byte{}, routes)
			ticketErr := client.ImportSessionTickets(ctx, nil, [32]byte{}, routes)
			for _, result := range []struct {
				call string
				err  error
			}{
				{"New", configErr}, {"Do", requestErr}, {"EventSource", sourceErr},
				{"WebSocket", socketErr}, {"RestoreSession", restoreErr}, {"ImportSessionTickets", ticketErr},
			} {
				if kind(result.err) != "invalid_proxy_protocol" {
					t.Errorf("%s error = %v, want invalid_proxy_protocol", result.call, result.err)
				}
			}
		})
	}
}

func TestProxyProtocolJSONOmitsDefaultAndEncodesHTTP2(t *testing.T) {
	for _, protocol := range []ProxyProtocol{"", ProxyHTTP2} {
		want := ""
		if protocol == ProxyHTTP2 {
			want = `"h2"`
		}
		wire, err := configWire(Config{Profile: profile, Protocol: "h1", Proxy: "https://proxy.test", ProxyProtocol: protocol})
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range []any{wire, SessionRoute{Proxy: "https://proxy.test", ProxyProtocol: protocol}} {
			data, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			if got := string(fields["proxy_protocol"]); got != want {
				t.Errorf("%T selector %q encoded as %q, want %q", value, protocol, got, want)
			}
		}
	}
}

func TestProxyProtocolTypedFlagsPreserveCredentialBits(t *testing.T) {
	proxy := "https://proxy.test"
	credentials := &ProxyCredentials{Username: "user", Password: "password"}
	for _, test := range []struct {
		protocol                            ProxyProtocol
		credentials                         *ProxyCredentials
		requestFlags, eventFlags, routeBits uint64
	}{
		{"", nil, 0, 16, 0},
		{"", credentials, 1, 48, 1},
		{ProxyHTTP2, nil, 8, 80, 2},
		{ProxyHTTP2, credentials, 9, 112, 3},
	} {
		request, err := requestOptionsWire(&Request{Proxy: &proxy, ProxyProtocol: test.protocol, ProxyCredentials: test.credentials}, nil, 0, 1024)
		if err != nil || request == nil || request.Flags != test.requestFlags {
			t.Errorf("request with selector %q and credentials %t: want flags %d, error = %v", test.protocol, test.credentials != nil, test.requestFlags, err)
		}
		source, err := eventSourceOpeningValue(1, "http://example.test/", EventSourceOptions{
			Protocol: "h1", Proxy: &proxy, ProxyProtocol: test.protocol, ProxyCredentials: test.credentials,
		})
		if err != nil || source.descriptor.Flags != test.eventFlags {
			t.Errorf("EventSource flags = %d, want %d, error = %v", source.descriptor.Flags, test.eventFlags, err)
		}
		socket, err := websocketOpeningValue(1, "ws://example.test/", WebSocketOptions{
			Protocol: "h1", Proxy: &proxy, ProxyProtocol: test.protocol, ProxyCredentials: test.credentials,
		})
		if err != nil || socket.route == nil || socket.route.Credentials != test.routeBits {
			t.Errorf("WebSocket with selector %q and credentials %t: want route bits %d, error = %v", test.protocol, test.credentials != nil, test.routeBits, err)
		}
		routes, _, err := ticketRoutes([]SessionRoute{{Proxy: proxy, ProxyProtocol: test.protocol, ProxyCredentials: test.credentials}})
		if err != nil || len(routes) != 1 || routes[0].Credentials != test.routeBits {
			t.Errorf("ticket route with selector %q and credentials %t: want route bits %d, error = %v", test.protocol, test.credentials != nil, test.routeBits, err)
		}
	}
}
