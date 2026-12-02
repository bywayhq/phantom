package phantom

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestHTTPSH2ProxySessionRouteIdentity(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("forwarded request reached the origin directly: %s", r.URL.Path)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(origin.Close)
	proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/ticket" || r.Host != origin.Listener.Addr().String() || r.TLS.Version != tls.VersionTLS13 {
			t.Errorf("unexpected forwarded request: %s %s host=%q TLS=%x", r.Method, r.URL.Path, r.Host, r.TLS.Version)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprint(w, r.TLS.DidResume)
	})
	config := Config{Protocol: "h2", ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw}}
	baseRequest := Request{Method: http.MethodGet, URL: origin.URL + "/ticket"}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	observe := func(t *testing.T, client *Client, request Request, resumed bool) {
		t.Helper()
		resp, err := client.Do(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := resp.Body.ReadAll(5)
		if err != nil || resp.Status != http.StatusOK || resp.Protocol != "h2" || string(body) != strconv.FormatBool(resumed) {
			t.Fatalf("expected outer TLS resumption=%t, got status=%d protocol=%q body=%q error=%v", resumed, resp.Status, resp.Protocol, body, err)
		}
	}

	t.Run("checkpoint default route", func(t *testing.T) {
		h2Config := config
		h2Config.Proxy, h2Config.ProxyProtocol = proxy.URL, ProxyHTTP2
		source := hookClient(t, h2Config)
		observe(t, source, baseRequest, false)
		key := [32]byte{42}
		checkpoint, err := source.ExportSession(ctx, key)
		if err != nil {
			t.Fatal(err)
		}

		h1Config := h2Config
		h1Config.ProxyProtocol = ""
		h1 := hookClient(t, h1Config)
		child, err := h1.RestoreSession(ctx, checkpoint, key, nil)
		if child != nil {
			_ = child.Close()
			t.Fatal("restore published a client for an HTTP/1 proxy route")
		}
		var failure *SessionSnapshotError
		if !errors.As(err, &failure) || failure.Kind != "incompatible" {
			t.Fatalf("restore with HTTP/1 proxy route: %v", err)
		}

		h2 := hookClient(t, h2Config)
		child, err = h2.RestoreSession(ctx, checkpoint, key, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = child.Close() })
		observe(t, child, baseRequest, true)
	})

	t.Run("request-only receiving route", func(t *testing.T) {
		source := hookClient(t, config)
		request := baseRequest
		request.Proxy, request.ProxyProtocol = &proxy.URL, ProxyHTTP2
		observe(t, source, request, false)
		key := [32]byte{43}
		checkpoint, err := source.ExportSession(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		tickets, err := source.ExportSessionTickets(ctx, key)
		if err != nil {
			t.Fatal(err)
		}

		h1Route := []SessionRoute{{Proxy: proxy.URL}}
		h2Route := []SessionRoute{{Proxy: proxy.URL, ProxyProtocol: ProxyHTTP2}}
		receiver := hookClient(t, config)
		child, err := receiver.RestoreSession(ctx, checkpoint, key, h1Route)
		if child != nil {
			_ = child.Close()
			t.Fatal("restore published a client for the wrong receiving route")
		}
		var checkpointFailure *SessionSnapshotError
		if !errors.As(err, &checkpointFailure) || checkpointFailure.Kind != "tickets" {
			t.Fatalf("restore with wrong receiving route: %v", err)
		}
		err = receiver.ImportSessionTickets(ctx, tickets, key, h1Route)
		var ticketFailure *StateTransferError
		if !errors.As(err, &ticketFailure) || ticketFailure.Kind != "session_ticket_policy" {
			t.Fatalf("ticket import with wrong receiving route: %v", err)
		}
		child, err = receiver.RestoreSession(ctx, checkpoint, key, h2Route)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = child.Close() })
		observe(t, child, request, true)

		if err := receiver.ImportSessionTickets(ctx, tickets, key, h2Route); err != nil {
			t.Fatal(err)
		}
		observe(t, receiver, request, true)
	})
}
