package phantom

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestConnectHeadersHTTP1PreserveOrderAndManagedBasic(t *testing.T) {
	origin := tlsPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.RequestURI != "/resource" {
			t.Errorf("tunneled origin request = %s %s", r.Method, r.RequestURI)
		}
		if len(r.Header.Values("X-Tunnel-Only")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 {
			t.Error("CONNECT fields reached the TLS origin")
		}
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, "tunneled")
	}))
	target := origin.Listener.Addr().String()
	proxy, done := requestBodyPeer(t, func(conn net.Conn, reader *bufio.Reader) error {
		start := "CONNECT " + target + " HTTP/1.1\r\nX-Tunnel-Only: first\r\n"
		end := "hOsT: " + target + "\r\nx-tunnel-only: second\r\n\r\n"
		exchanges := []struct{ head, reply string }{
			{
				start + end,
				"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"connect-fields\"\r\nContent-Length: 0\r\n\r\n",
			},
			{
				start + "pRoXy-AuThOrIzAtIoN: Basic dXNlcjpzZWNyZXQ=\r\n" + end,
				"HTTP/1.1 200 Connection Established\r\n\r\n",
			},
		}
		for index, exchange := range exchanges {
			head, err := requestBodyHead(reader)
			if err != nil {
				return err
			}
			if head != exchange.head {
				t.Errorf("CONNECT attempt %d = %q, want %q", index+1, head, exchange.head)
				return fmt.Errorf("unexpected CONNECT attempt %d", index+1)
			}
			if _, err := io.WriteString(conn, exchange.reply); err != nil {
				return err
			}
		}
		return relayHTTP1ProxyConnect(conn, reader, target)
	})
	client := hookClient(t, Config{
		Proxy:              proxy,
		ProxyCredentials:   &ProxyCredentials{Username: "user", Password: "secret"},
		AdditionalRootsDER: [][]byte{origin.Certificate().Raw},
		ConnectHeaders: []ConnectHeader{
			ConnectField(Header{Name: "X-Tunnel-Only", Value: []byte("first")}),
			ConnectProxyAuthorization("pRoXy-AuThOrIzAtIoN"),
			ConnectAuthority("hOsT"),
			ConnectField(Header{Name: "x-tunnel-only", Value: []byte("second")}),
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	checkRequestOptionsResponse(t, ctx, client, Request{Method: http.MethodGet, URL: origin.URL + "/resource"}, "h1", "tunneled")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("HTTP/1.1 proxy relay did not finish", ctx.Err())
	}
}

func TestConnectHeadersHTTPSH2OverrideStaysOnCONNECT(t *testing.T) {
	const binaryValue = "\xff\x80"
	origin := tlsPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("X-Tunnel-Only")) != 0 || len(r.Header.Values("X-Tunnel-Override")) != 0 {
			t.Error("CONNECT fields reached the TLS origin")
		}
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, r.URL.Path)
	}))
	target := origin.Listener.Addr().String()
	var tunnels atomic.Int32
	var forwarded atomic.Int32
	proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != target {
			t.Errorf("proxy authority = %q, want %q", r.Host, target)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defaults := r.Header.Values("X-Tunnel-Only")
		override := r.Header.Values("X-Tunnel-Override")
		switch r.Method {
		case http.MethodConnect:
			attempt := tunnels.Add(1)
			var wantDefaults, wantOverride []string
			if attempt == 2 {
				wantOverride = []string{"request"}
			} else {
				wantDefaults = []string{"client", binaryValue}
			}
			if !slices.Equal(defaults, wantDefaults) || !slices.Equal(override, wantOverride) {
				t.Errorf("CONNECT %d fields = %q and %q, want %q and %q", attempt, defaults, override, wantDefaults, wantOverride)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			relayHTTPSH2ProxyConnect(w, r, target)
		case http.MethodGet:
			forwarded.Add(1)
			if r.URL.RequestURI() != "/forwarded" || len(defaults) != 0 || len(override) != 0 {
				t.Errorf("forwarded request = %q with CONNECT fields %q and %q", r.URL.RequestURI(), defaults, override)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, "plain proxy response")
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	client := hookClient(t, Config{
		Proxy:                   proxy.URL,
		ProxyProtocol:           ProxyHTTP2,
		AdditionalRootsDER:      [][]byte{origin.Certificate().Raw},
		ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw},
		ConnectHeaders: []ConnectHeader{
			ConnectAuthority("Host"),
			ConnectField(Header{Name: "X-Tunnel-Only", Value: []byte("client")}),
			ConnectField(Header{Name: "x-tunnel-only", Value: []byte(binaryValue), Sensitive: true}),
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	checkRequestOptionsResponse(t, ctx, client, Request{Method: http.MethodGet, URL: origin.URL + "/default"}, "h1", "/default")
	checkRequestOptionsResponse(t, ctx, client, Request{
		Method: http.MethodGet, URL: origin.URL + "/override", Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2,
		ConnectHeaders: []ConnectHeader{
			ConnectField(Header{Name: "X-Tunnel-Override", Value: []byte("request")}),
			ConnectAuthority("Host"),
		},
	}, "h1", "/override")
	checkRequestOptionsResponse(t, ctx, client, Request{Method: http.MethodGet, URL: origin.URL + "/inherited"}, "h1", "/inherited")
	checkRequestOptionsResponse(t, ctx, client, Request{
		Method: http.MethodGet, URL: "http://" + target + "/forwarded", Protocol: "h2",
	}, "h2", "plain proxy response")
	if tunnels.Load() != 3 || forwarded.Load() != 1 {
		t.Fatalf("the HTTPS proxy received %d CONNECT requests and %d forward requests", tunnels.Load(), forwarded.Load())
	}
}

func TestConnectHeadersRejectInvalidTemplatesBeforeIO(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	address := listener.Addr().String()
	proxy := "http://" + address
	client := hookClient(t, Config{})
	for _, test := range []struct {
		name        string
		headers     []ConnectHeader
		credentials *ProxyCredentials
	}{
		{"empty template", []ConnectHeader{}, nil},
		{"duplicate Host", []ConnectHeader{ConnectAuthority("Host"), ConnectAuthority("host")}, nil},
		{"missing authorization slot", []ConnectHeader{ConnectAuthority("Host")}, &ProxyCredentials{Username: "user", Password: "secret"}},
		{"authorization slot without credentials", []ConnectHeader{ConnectAuthority("Host"), ConnectProxyAuthorization("Proxy-Authorization")}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			response, err := client.Do(context.Background(), Request{
				Method: http.MethodGet, URL: "https://" + address, Proxy: &proxy,
				ProxyCredentials: test.credentials, ConnectHeaders: test.headers,
			})
			if response != nil {
				_ = response.Body.Close()
			}
			var failure *Error
			if !errors.As(err, &failure) || failure.Kind != "invalid_connect_headers" {
				t.Fatalf("invalid template returned %v, want invalid_connect_headers", err)
			}
		})
	}
	if err := listener.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.AcceptTCP(); err == nil {
		_ = conn.Close()
		t.Error("invalid CONNECT template opened a TCP connection")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
}
