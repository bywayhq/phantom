package phantom

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const connectUDPWireTemplate = "https://proxy.test/udp/{target_host}/{target_port}/"

func TestConnectUDPRejectsInvalidSelectionsBeforeNativeLoading(t *testing.T) {
	client := &Client{headerHooks: []HeaderHook{func(context.Context, *HeaderHookContext) error { return nil }}}
	client.id.Store(1)
	ctx := context.Background()
	proxy, direct := "https://proxy.test/", ""
	valid := &ConnectUDPProxy{Template: connectUDPWireTemplate}
	for _, test := range []struct {
		name          string
		udp           *ConnectUDPProxy
		proxy         *string
		proxyProtocol ProxyProtocol
		credentials   *ProxyCredentials
		want          string
	}{
		{name: "empty template", udp: &ConnectUDPProxy{}, want: "invalid_connect_udp_proxy"},
		{name: "unknown transport", udp: &ConnectUDPProxy{Template: connectUDPWireTemplate, Transport: "auto"}, want: "invalid_connect_udp_transport"},
		{name: "ordinary proxy", udp: valid, proxy: &proxy, want: "conflicting_proxy_route"},
		{name: "ordinary protocol", udp: valid, proxyProtocol: ProxyHTTP2, want: "conflicting_proxy_route"},
		{name: "ordinary credentials", udp: valid, credentials: &ProxyCredentials{}, want: "conflicting_proxy_route"},
		{name: "explicit direct override", udp: valid, proxy: &direct, want: "conflicting_proxy_route"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, requestErr := client.Do(ctx, Request{Method: "GET", URL: "http://example.test/", ConnectUDP: test.udp,
				Proxy: test.proxy, ProxyProtocol: test.proxyProtocol, ProxyCredentials: test.credentials})
			_, sourceErr := client.EventSource(ctx, "http://example.test/", EventSourceOptions{Protocol: "h1", ConnectUDP: test.udp,
				Proxy: test.proxy, ProxyProtocol: test.proxyProtocol, ProxyCredentials: test.credentials})
			_, socketErr := client.WebSocket(ctx, "ws://example.test/", WebSocketOptions{Protocol: "h1", ConnectUDP: test.udp,
				Proxy: test.proxy, ProxyProtocol: test.proxyProtocol, ProxyCredentials: test.credentials})
			results := map[string]error{"Do": requestErr, "EventSource": sourceErr, "WebSocket": socketErr}
			// Config and receiving routes express direct through a zero string.
			if test.proxy != &direct {
				var selected string
				if test.proxy != nil {
					selected = *test.proxy
				}
				_, results["New"] = New(Config{Profile: profile, Protocol: "h1", ConnectUDP: test.udp,
					Proxy: selected, ProxyProtocol: test.proxyProtocol, ProxyCredentials: test.credentials})
				routes := []SessionRoute{{ConnectUDP: test.udp, Proxy: selected, ProxyProtocol: test.proxyProtocol, ProxyCredentials: test.credentials}}
				_, results["RestoreSession"] = client.RestoreSession(ctx, nil, [32]byte{}, routes)
				results["ImportSessionTickets"] = client.ImportSessionTickets(ctx, nil, [32]byte{}, routes)
			}
			for operation, err := range results {
				if kind(err) != test.want {
					t.Errorf("%s error = %v, want %s", operation, err, test.want)
				}
			}
		})
	}
}

func TestConnectUDPWireTransportAndCredentials(t *testing.T) {
	credentials := &ProxyCredentials{Username: "user", Password: "password"}
	for _, test := range []struct {
		transport                ConnectUDPTransport
		requestRoute, event, row uint64
	}{
		{"", 3, 144, 4},
		{ConnectUDPHTTP3, 3, 144, 4},
		{ConnectUDPHTTP2, 4, 272, 8},
		{ConnectUDPHTTP1, 5, 400, 12},
	} {
		for _, auth := range []*ProxyCredentials{nil, credentials} {
			udp := &ConnectUDPProxy{Template: connectUDPWireTemplate, Transport: test.transport, Credentials: auth}
			requestFlags, eventFlags, rowFlags := uint64(0), test.event, test.row
			if auth != nil {
				requestFlags, eventFlags, rowFlags = 1, eventFlags|32, rowFlags|1
			}
			request, err := requestOptionsWire(&Request{ConnectUDP: udp}, nil, 0, 1024)
			if err != nil || request == nil || request.Route != test.requestRoute || request.Flags != requestFlags || request.Proxy.Length != uint64(len(udp.Template)) {
				t.Errorf("request route %q, credentials %t: error = %v", test.transport, auth != nil, err)
			}
			event, err := eventSourceOpeningValue(1, "http://example.test/", EventSourceOptions{Protocol: "h1", ConnectUDP: udp})
			if err != nil || event.descriptor.Flags != eventFlags || event.descriptor.Proxy.Length != uint64(len(udp.Template)) {
				t.Errorf("EventSource route %q, credentials %t: flags = %d, error = %v", test.transport, auth != nil, event.descriptor.Flags, err)
			}
			socket, err := websocketOpeningValue(1, "ws://example.test/", WebSocketOptions{ConnectUDP: udp})
			if err != nil || socket.route == nil || socket.route.Credentials != rowFlags || socket.route.Proxy.Length != uint64(len(udp.Template)) {
				t.Errorf("WebSocket route %q, credentials %t: error = %v", test.transport, auth != nil, err)
			}
			routes, _, err := ticketRoutes([]SessionRoute{{ConnectUDP: udp}})
			if err != nil || len(routes) != 1 || routes[0].Credentials != rowFlags || routes[0].Proxy.Length != uint64(len(udp.Template)) {
				t.Errorf("ticket route %q, credentials %t: error = %v", test.transport, auth != nil, err)
			}
		}
	}
}

func TestConnectUDPJSONProjectionAndRouteTextLimits(t *testing.T) {
	for _, test := range []struct {
		udp  *ConnectUDPProxy
		want string
	}{
		{nil, ""},
		{&ConnectUDPProxy{Template: "https://proxy.test/{target_host}/{target_port}"}, `{"template":"https://proxy.test/{target_host}/{target_port}"}`},
		{&ConnectUDPProxy{Template: "https://proxy.test/{target_host}/{target_port}", Transport: ConnectUDPHTTP2, Credentials: &ProxyCredentials{}}, `{"template":"https://proxy.test/{target_host}/{target_port}","transport":"h2","credentials":{"username":"","password":""}}`},
	} {
		wire, err := configWire(Config{Profile: profile, Protocol: "h1", ConnectUDP: test.udp})
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range []any{wire, SessionRoute{ConnectUDP: test.udp}} {
			data, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			if got := string(fields["connect_udp"]); got != test.want {
				t.Errorf("%T connect_udp = %s, want %s", value, got, test.want)
			}
		}
	}
	udp := &ConnectUDPProxy{Template: strings.Repeat("a", 32*1024), Credentials: &ProxyCredentials{Password: strings.Repeat("b", 32*1024+1)}}
	_, configErr := configWire(Config{Profile: profile, Protocol: "h1", ConnectUDP: udp})
	_, requestErr := requestOptionsWire(&Request{ConnectUDP: udp}, nil, 0, 64*1024)
	_, sourceErr := eventSourceOpeningValue(1, "http://example.test/", EventSourceOptions{Protocol: "h1", ConnectUDP: udp})
	_, socketErr := websocketOpeningValue(1, "ws://example.test/", WebSocketOptions{ConnectUDP: udp})
	_, _, ticketErr := ticketRoutes([]SessionRoute{{ConnectUDP: udp}})
	client := &Client{}
	client.id.Store(1)
	_, restoreErr := client.RestoreSession(context.Background(), nil, [32]byte{}, []SessionRoute{{ConnectUDP: udp}})
	for operation, err := range map[string]error{"Config": configErr, "Request": requestErr, "EventSource": sourceErr,
		"WebSocket": socketErr, "tickets": ticketErr, "restore": restoreErr} {
		if kind(err) != "input_limit" {
			t.Errorf("%s error = %v, want input_limit", operation, err)
		}
	}
}
