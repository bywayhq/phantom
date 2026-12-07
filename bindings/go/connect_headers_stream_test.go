package phantom

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestConnectHeadersOnStreams(t *testing.T) {
	const field = "X-Proxy-Stream"
	var events atomic.Int32
	origin := tlsPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(field) != "" {
			t.Error("CONNECT field reached the event origin")
		}
		w.Header().Set("Connection", "close")
		if r.URL.Path == "/raw" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: raw\n\n")
			return
		}
		if events.Add(1) == 1 {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "id: first\ndata: ready\n\n")
			return
		}
		if r.Header.Get("Last-Event-ID") != "first" {
			t.Error("reconnect lost the event ID")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	socketURL, socketDone, _ := websocketPeer(t, func(_ net.Conn, peer *bufio.ReadWriter, r *http.Request) error {
		if r.Header.Get(field) != "" {
			return fmt.Errorf("CONNECT field reached the WebSocket origin")
		}
		if err := writeWebSocketFrame(peer, 1, true, []byte("route")); err != nil {
			return err
		}
		return peer.Flush()
	})
	targets := map[string]string{
		origin.Listener.Addr().String():        "events",
		strings.TrimPrefix(socketURL, "ws://"): "socket",
	}
	proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
		expected := targets[r.Host]
		if expected == "" || r.Header.Get(field) != expected {
			t.Error("proxy received a missing or different CONNECT field")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		relayHTTPSH2ProxyConnect(w, r, r.Host)
	})
	client := hookClient(t, Config{
		AdditionalRootsDER:      [][]byte{origin.Certificate().Raw},
		ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw},
	})
	headers := func(value string) []ConnectHeader {
		return []ConnectHeader{
			ConnectAuthority("Host"),
			ConnectField(Header{Name: field, Value: []byte(value)}),
		}
	}

	t.Run("Events", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		response, err := client.Events(ctx, Request{
			Method: http.MethodGet, URL: origin.URL + "/raw", Protocol: "h1",
			Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2, ConnectHeaders: headers("events"),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Events.Close()
		if event, err := response.Events.Next(); err != nil || event.Data != "raw" {
			t.Fatalf("raw event = %+v, error = %v", event, err)
		}
	})

	t.Run("EventSource", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		initialRetry := time.Duration(0)
		maxReconnects := uint64(1)
		source, err := client.EventSource(ctx, origin.URL, EventSourceOptions{
			Protocol: "h1", Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2,
			ConnectHeaders: headers("events"), InitialRetry: &initialRetry, MaxReconnects: &maxReconnects,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer source.Close()
		if event, err := source.Next(ctx); err != nil || event.ID != "first" || event.Data != "ready" {
			t.Fatalf("first event = %+v, error = %v", event, err)
		}
		if _, err := source.Next(ctx); !errors.Is(err, io.EOF) || events.Load() != 2 {
			t.Fatalf("source completion = %v, origin requests = %d", err, events.Load())
		}
	})

	t.Run("WebSocket", func(t *testing.T) {
		websocketRouteOpening(t, client, socketURL, WebSocketOptions{
			Protocol: "h1", Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2, ConnectHeaders: headers("socket"),
		})
		awaitWebSocketPeer(t, socketDone)
	})
}
