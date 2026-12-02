package phantom

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProxyDigestTicketRouteIdentity(t *testing.T) {
	const path = "/tickets"
	const nonce = "ticket-nonce"
	origin := tlsPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("unexpected origin request")
		}
		w.Header().Set("Connection", "close")
		_, _ = fmt.Fprint(w, r.TLS.DidResume)
	}))
	authority := origin.Listener.Addr().String()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != authority {
			t.Errorf("unexpected proxy target: %s %s", r.Method, r.Host)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		value := r.Header.Get("Proxy-Authorization")
		if value == "" {
			w.Header().Set("Proxy-Authenticate", digestProxyChallenge("SHA-256", nonce, false))
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		proof, err := verifyDigestProxyAuthorization(value, r.Method, authority, "SHA-256", nonce)
		if err != nil {
			t.Errorf("proxy authentication: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		upstream, err := net.DialTimeout("tcp", authority, 3*time.Second)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		connection, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer connection.Close()
		deadline := time.Now().Add(8 * time.Second)
		_ = upstream.SetDeadline(deadline)
		_ = connection.SetDeadline(deadline)
		_, _ = fmt.Fprintf(buffered, "HTTP/1.1 200 Connection Established\r\nProxy-Authentication-Info: %s\r\n\r\n", proof.information)
		if err := buffered.Flush(); err != nil {
			t.Error(err)
			return
		}
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(upstream, buffered)
			_ = upstream.Close()
			close(done)
		}()
		_, _ = io.Copy(connection, upstream)
		_ = connection.Close()
		<-done
	}))
	t.Cleanup(proxy.Close)
	credentials := &ProxyDigestCredentials{Username: digestProxyUsername, Password: digestProxyPassword}
	config := Config{Protocol: "h1", AdditionalRootsDER: [][]byte{origin.Certificate().Raw}}
	request := Request{
		Method: http.MethodGet, URL: origin.URL + path,
		Proxy: &proxy.URL, ProxyDigestCredentials: credentials,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	source := hookClient(t, config)
	checkRequestOptionsResponse(t, ctx, source, request, "h1", "false")
	key := [32]byte{42}
	tickets, err := source.ExportSessionTickets(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := source.ExportSession(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	matching := SessionRoute{Proxy: proxy.URL, ProxyDigestCredentials: credentials}
	for _, test := range []struct {
		name  string
		route SessionRoute
	}{
		{"Basic", SessionRoute{Proxy: proxy.URL, ProxyCredentials: &ProxyCredentials{Username: digestProxyUsername, Password: digestProxyPassword}}},
		{"MD5 opt-in", SessionRoute{Proxy: proxy.URL, ProxyDigestCredentials: &ProxyDigestCredentials{Username: digestProxyUsername, Password: digestProxyPassword, AllowLegacyMD5: true}}},
		{"wrong password", SessionRoute{Proxy: proxy.URL, ProxyDigestCredentials: &ProxyDigestCredentials{Username: digestProxyUsername, Password: "wrong-password"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			receiver := hookClient(t, config)
			err := receiver.ImportSessionTickets(ctx, tickets, key, []SessionRoute{test.route})
			var failure *StateTransferError
			if !errors.As(err, &failure) || failure.Kind != "session_ticket_policy" {
				t.Fatalf("ticket import with mismatched credentials: %v", err)
			}
		})
	}

	receiver := hookClient(t, config)
	if err := receiver.ImportSessionTickets(ctx, tickets, key, []SessionRoute{matching}); err != nil {
		t.Fatal(err)
	}
	checkRequestOptionsResponse(t, ctx, receiver, request, "h1", "true")
	restored, err := receiver.RestoreSession(ctx, checkpoint, key, []SessionRoute{matching})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	checkRequestOptionsResponse(t, ctx, restored, request, "h1", "true")

	config.Proxy = proxy.URL
	config.ProxyDigestCredentials = credentials
	authenticated := hookClient(t, config)
	_, err = authenticated.ExportSession(ctx, key)
	var failure *SessionSnapshotError
	if !errors.As(err, &failure) || failure.Kind != "unsupported" {
		t.Fatalf("checkpoint with authenticated default route: %v", err)
	}
}
