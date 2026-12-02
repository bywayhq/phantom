package phantom

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestDigestProxyEventSourceReconnectKeepsRoute(t *testing.T) {
	const path = "/events"
	const nonce = "event-nonce"
	origin := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(origin.Close)
	var authenticated atomic.Int32
	proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != origin.Listener.Addr().String() || r.URL.Path != path {
			t.Errorf("unexpected source target: %s %s", r.Host, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		value := r.Header.Get("Proxy-Authorization")
		if value == "" {
			w.Header().Set("Proxy-Authenticate", digestProxyChallenge("SHA-256", nonce, false))
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		proof, err := verifyDigestProxyAuthorization(value, r.Method, path, "SHA-256", nonce)
		if err != nil {
			t.Errorf("source proxy authentication: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Proxy-Authentication-Info", proof.information)
		switch authenticated.Add(1) {
		case 1:
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "id: first\ndata: authenticated\n\n")
		case 2:
			if got := r.Header.Get("Last-Event-ID"); got != "first" {
				t.Errorf("reconnect Last-Event-ID = %q", got)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("unexpected authenticated reconnect")
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	client := hookClient(t, Config{ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw}})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	zero := time.Duration(0)
	one := uint64(1)
	source, err := client.EventSource(ctx, origin.URL+path, EventSourceOptions{
		Protocol: "h2", Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2,
		ProxyDigestCredentials: &ProxyDigestCredentials{Username: digestProxyUsername, Password: digestProxyPassword},
		InitialRetry:           &zero, MaxReconnects: &one,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if event, err := source.Next(ctx); err != nil || event.ID != "first" || event.Data != "authenticated" {
		t.Fatalf("source event = %+v, error = %v", event, err)
	}
	if _, err := source.Next(ctx); !errors.Is(err, io.EOF) || authenticated.Load() != 2 {
		t.Fatalf("source completion = %v, authenticated requests = %d", err, authenticated.Load())
	}
}
