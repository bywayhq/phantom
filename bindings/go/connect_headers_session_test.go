package phantom

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"
)

func TestConnectHeadersSessionRouteIdentity(t *testing.T) {
	origin := tlsPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = fmt.Fprint(w, r.TLS.DidResume)
	}))
	target := origin.Listener.Addr().String()
	proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
		if !slices.Equal(r.Header.Values("X-Tunnel-Session"), []string{"one", "two"}) {
			t.Error("proxy received different CONNECT fields")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		relayHTTPSH2ProxyConnect(w, r, target)
	})
	config := Config{
		Protocol:                "h1",
		AdditionalRootsDER:      [][]byte{origin.Certificate().Raw},
		ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw},
	}
	first := Header{Name: "X-Tunnel-Session", Value: []byte("one"), Sensitive: true}
	second := Header{Name: "X-Tunnel-Session", Value: []byte("two")}
	host := ConnectAuthority("Host")
	headers := []ConnectHeader{host, ConnectField(first), ConnectField(second)}
	request := Request{
		Method: http.MethodGet, URL: origin.URL,
		Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2, ConnectHeaders: headers,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	source := hookClient(t, config)
	checkRequestOptionsResponse(t, ctx, source, request, "h1", "false")

	key := [32]byte{73}
	tickets, err := source.ExportSessionTickets(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := source.ExportSession(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	nonsensitive := first
	nonsensitive.Sensitive = false
	for _, test := range []struct {
		name    string
		headers []ConnectHeader
	}{
		{"profile template", nil},
		{"field order", []ConnectHeader{host, ConnectField(second), ConnectField(first)}},
		{"sensitivity", []ConnectHeader{host, ConnectField(nonsensitive), ConnectField(second)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			receiver := hookClient(t, config)
			routes := []SessionRoute{{Proxy: proxy.URL, ProxyProtocol: ProxyHTTP2, ConnectHeaders: test.headers}}
			err := receiver.ImportSessionTickets(ctx, tickets, key, routes)
			var failure *StateTransferError
			if !errors.As(err, &failure) || failure.Kind != "session_ticket_policy" {
				t.Fatalf("ticket import with different CONNECT fields: %v", err)
			}
		})
	}

	matching := []SessionRoute{{Proxy: proxy.URL, ProxyProtocol: ProxyHTTP2, ConnectHeaders: headers}}
	receiver := hookClient(t, config)
	if err := receiver.ImportSessionTickets(ctx, tickets, key, matching); err != nil {
		t.Fatal(err)
	}
	checkRequestOptionsResponse(t, ctx, receiver, request, "h1", "true")
	restored, err := receiver.RestoreSession(ctx, checkpoint, key, matching)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	checkRequestOptionsResponse(t, ctx, restored, request, "h1", "true")
}
