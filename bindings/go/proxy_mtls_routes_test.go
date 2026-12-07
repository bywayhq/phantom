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
	"testing"
	"time"
)

func TestProxyMTLSTicketAndCheckpointIdentity(t *testing.T) {
	identity := newClientIdentityFixture(t)
	sourceCertificate := identity.parse(t, false)
	receivingCertificate := identity.parse(t, true)
	otherCertificate := newClientIdentityFixture(t).parse(t, true)
	origin := tlsPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = fmt.Fprint(w, r.TLS.DidResume)
	}))
	target := origin.Listener.Addr().String()
	proxyResumptions := make(chan bool, 8)
	proxy := clientIdentityPeer(t, identity, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyResumptions <- r.TLS.DidResume
		relayHTTPSHTTP1ProxyConnect(t, w, r, target)
	}))
	config := Config{
		Protocol:                "h1",
		AdditionalRootsDER:      [][]byte{origin.Certificate().Raw},
		ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	checkRequest := func(client *Client, certificate *ClientCertificate, resume bool) {
		t.Helper()
		request := Request{
			Method: http.MethodGet, URL: origin.URL,
			Proxy: &proxy.URL, ProxyClientCertificate: certificate,
		}
		checkRequestOptionsResponse(t, ctx, client, request, "h1", fmt.Sprint(resume))
		select {
		case observed := <-proxyResumptions:
			if observed != resume {
				t.Errorf("proxy TLS resumed = %v, want %v", observed, resume)
			}
		case <-ctx.Done():
			t.Fatal("missing proxy TLS receipt", ctx.Err())
		}
	}

	source := hookClient(t, config)
	checkRequest(source, sourceCertificate, false)
	if err := sourceCertificate.Close(); err != nil {
		t.Fatal(err)
	}
	key := [32]byte{71}
	tickets, err := source.ExportSessionTickets(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := source.ExportSession(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	receiver := hookClient(t, config)
	for _, certificate := range []*ClientCertificate{nil, otherCertificate} {
		routes := []SessionRoute{{Proxy: proxy.URL, ProxyClientCertificate: certificate}}
		var failure *StateTransferError
		if err := receiver.ImportSessionTickets(ctx, tickets, key, routes); !errors.As(err, &failure) || failure.Kind != "session_ticket_policy" {
			t.Fatalf("ticket import with different proxy identity: %v", err)
		}
	}
	matching := []SessionRoute{{Proxy: proxy.URL, ProxyClientCertificate: receivingCertificate}}
	if err := receiver.ImportSessionTickets(ctx, tickets, key, matching); err != nil {
		t.Fatal(err)
	}
	checkRequest(receiver, receivingCertificate, true)
	restored, err := receiver.RestoreSession(ctx, checkpoint, key, matching)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	checkRequest(restored, receivingCertificate, true)
}

func TestProxyMTLSOnSecureStreams(t *testing.T) {
	identity := newClientIdentityFixture(t)
	certificate := identity.parse(t, true)
	eventOrigin := tlsPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "id: first\ndata: via authenticated proxy\n\n")
	}))
	socketURL, socketDone, socketRoots := websocketPeer(t, func(_ net.Conn, stream *bufio.ReadWriter, _ *http.Request) error {
		if err := writeWebSocketFrame(stream, 1, true, []byte("route")); err != nil {
			return err
		}
		return stream.Flush()
	}, true)
	eventTarget := eventOrigin.Listener.Addr().String()
	socketTarget := strings.TrimPrefix(socketURL, "wss://")
	proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case eventTarget:
			relayHTTPSH2ProxyConnect(w, r, eventTarget)
		case socketTarget:
			relayHTTPSH2ProxyConnect(w, r, socketTarget)
		default:
			t.Errorf("unexpected CONNECT target: %s", r.Host)
			w.WriteHeader(http.StatusBadRequest)
		}
	}, identity)
	client := hookClient(t, Config{
		AdditionalRootsDER:      append([][]byte{eventOrigin.Certificate().Raw}, socketRoots...),
		ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	source, err := client.EventSource(ctx, eventOrigin.URL, EventSourceOptions{
		Protocol: "h1", Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2, ProxyClientCertificate: certificate,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	event, err := source.Next(ctx)
	if err != nil || event.ID != "first" || event.Data != "via authenticated proxy" {
		t.Fatalf("first event = %+v, error = %v", event, err)
	}
	websocketRouteOpening(t, client, socketURL, WebSocketOptions{
		Protocol: "h1", Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2, ProxyClientCertificate: certificate,
	})
	awaitWebSocketPeer(t, socketDone)
}
