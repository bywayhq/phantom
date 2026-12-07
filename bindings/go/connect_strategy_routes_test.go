package phantom

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newSpeculativeH1Proxy(t *testing.T, secure bool, targets ...string) *httptest.Server {
	t.Helper()
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || !slices.Contains(targets, r.Host) {
			t.Errorf("unexpected proxy request: %s %s", r.Method, r.Host)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn, stream, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Error(err)
			return
		}
		if err := peekProxyClientHello(stream.Reader); err != nil {
			t.Error(err)
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			t.Error(err)
			return
		}
		if err := relayHTTP1ProxyConnect(conn, stream.Reader, r.Host); err != nil {
			t.Error(err)
		}
	}))
	if secure {
		proxy.StartTLS()
	} else {
		proxy.Start()
	}
	t.Cleanup(proxy.Close)
	return proxy
}

func TestConnectStrategyOnSecureStreams(t *testing.T) {
	var events atomic.Int32
	eventOrigin := tlsPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	socketURL, socketDone, socketRoots := websocketPeer(t, func(_ net.Conn, stream *bufio.ReadWriter, _ *http.Request) error {
		if err := writeWebSocketFrame(stream, 1, true, []byte("route")); err != nil {
			return err
		}
		return stream.Flush()
	}, true)
	proxy := newSpeculativeH1Proxy(t, true, eventOrigin.Listener.Addr().String(), strings.TrimPrefix(socketURL, "wss://"))
	client := hookClient(t, Config{
		AdditionalRootsDER:      append([][]byte{eventOrigin.Certificate().Raw}, socketRoots...),
		ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	t.Run("Events", func(t *testing.T) {
		response, err := client.Events(ctx, Request{
			Method: http.MethodGet, URL: eventOrigin.URL + "/raw", Protocol: "h1",
			Proxy: &proxy.URL, ConnectStrategy: ConnectSpeculativeTLS,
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
		initialRetry := time.Duration(0)
		maxReconnects := uint64(1)
		source, err := client.EventSource(ctx, eventOrigin.URL, EventSourceOptions{
			Protocol: "h1", Proxy: &proxy.URL, ConnectStrategy: ConnectSpeculativeTLS,
			InitialRetry: &initialRetry, MaxReconnects: &maxReconnects,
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
			Protocol: "h1", Proxy: &proxy.URL, ConnectStrategy: ConnectSpeculativeTLS,
		})
		awaitWebSocketPeer(t, socketDone)
	})
}

func TestConnectStrategySessionRouteIdentity(t *testing.T) {
	origin := tlsPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = fmt.Fprint(w, r.TLS.DidResume)
	}))
	proxy := newSpeculativeH1Proxy(t, false, origin.Listener.Addr().String()).URL
	config := Config{Protocol: "h1", AdditionalRootsDER: [][]byte{origin.Certificate().Raw}}
	request := Request{
		Method: http.MethodGet, URL: origin.URL, Proxy: &proxy, ConnectStrategy: ConnectSpeculativeTLS,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	source := hookClient(t, config)
	checkRequestOptionsResponse(t, ctx, source, request, "h1", "false")

	key := [32]byte{79}
	tickets, err := source.ExportSessionTickets(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := source.ExportSession(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	receiver := hookClient(t, config)
	sequential := []SessionRoute{{Proxy: proxy, ConnectStrategy: ConnectSequential}}
	var failure *StateTransferError
	if err := receiver.ImportSessionTickets(ctx, tickets, key, sequential); !errors.As(err, &failure) || failure.Kind != "session_ticket_policy" {
		t.Fatalf("ticket import with a sequential tunnel strategy: %v", err)
	}

	matching := []SessionRoute{{Proxy: proxy, ConnectStrategy: ConnectSpeculativeTLS}}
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
