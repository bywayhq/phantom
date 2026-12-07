package phantom

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"testing"
	"time"
)

func relayHTTP1ProxyConnect(conn net.Conn, reader *bufio.Reader, target string) error {
	address, err := netip.ParseAddrPort(target)
	if err != nil || !address.Addr().IsLoopback() {
		return fmt.Errorf("CONNECT relay target must be a loopback address: %q", target)
	}
	upstream, err := net.DialTimeout("tcp", target, 3*time.Second)
	if err != nil {
		return err
	}
	defer upstream.Close()
	if err := upstream.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, reader)
		_ = upstream.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(conn, upstream)
	_ = conn.Close()
	<-done
	return nil
}

func peekProxyClientHello(reader *bufio.Reader) error {
	prefix, err := reader.Peek(6)
	if err != nil {
		return fmt.Errorf("read origin ClientHello prefix: %w", err)
	}
	// TLS record type handshake, TLS major version, handshake type ClientHello.
	if prefix[0] != 22 || prefix[1] != 3 || prefix[5] != 1 {
		return fmt.Errorf("origin ClientHello prefix = %x", prefix)
	}
	return nil
}

func TestConnectStrategyControlsOriginTLSBeforeAcceptance(t *testing.T) {
	speculative, sequential := ConnectSpeculativeTLS, ConnectSequential
	for _, test := range []struct {
		name     string
		config   ConnectStrategy
		override *ConnectStrategy
		early    bool
	}{
		{name: "default sequential"},
		{name: "configured speculative", config: ConnectSpeculativeTLS, early: true},
		{name: "request selects speculative", override: &speculative, early: true},
		{name: "request selects sequential", config: ConnectSpeculativeTLS, override: &sequential},
	} {
		t.Run(test.name, func(t *testing.T) {
			origin := tlsPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.RequestURI != "/tunnel" || len(r.Header.Values("X-Tunnel-Opening")) != 0 {
					t.Errorf("TLS origin request = %s with CONNECT fields %q", r.RequestURI, r.Header.Values("X-Tunnel-Opening"))
				}
				w.Header().Set("Connection", "close")
				_, _ = io.WriteString(w, "tunneled")
			}))
			target := origin.Listener.Addr().String()
			proxy, done := requestBodyPeer(t, func(conn net.Conn, reader *bufio.Reader) error {
				head, err := requestBodyHead(reader)
				if err != nil {
					return err
				}
				want := "CONNECT " + target + " HTTP/1.1\r\nX-Tunnel-Opening: loopback\r\nHost: " + target + "\r\n\r\n"
				if head != want {
					return fmt.Errorf("CONNECT = %q, want %q", head, want)
				}
				if test.early {
					// Leave the observed ClientHello buffered for the real origin.
					if err := peekProxyClientHello(reader); err != nil {
						return err
					}
				} else {
					if err := conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
						return err
					}
					if data, err := reader.Peek(1); !errors.Is(err, os.ErrDeadlineExceeded) {
						return fmt.Errorf("sequential CONNECT received %x before acceptance: %v", data, err)
					}
					if err := conn.SetReadDeadline(time.Now().Add(8 * time.Second)); err != nil {
						return err
					}
				}
				if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return err
				}
				return relayHTTP1ProxyConnect(conn, reader, target)
			})
			headers := []ConnectHeader{
				ConnectField(Header{Name: "X-Tunnel-Opening", Value: []byte("loopback")}),
				ConnectAuthority("Host"),
			}
			client := hookClient(t, Config{
				Proxy: proxy, ConnectStrategy: test.config, ConnectHeaders: headers,
				AdditionalRootsDER: [][]byte{origin.Certificate().Raw},
			})
			request := Request{Method: http.MethodGet, URL: origin.URL + "/tunnel"}
			if test.override != nil {
				request.Proxy, request.ConnectStrategy, request.ConnectHeaders = &proxy, *test.override, headers
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			checkRequestOptionsResponse(t, ctx, client, request, "h1", "tunneled")
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("CONNECT relay did not finish", ctx.Err())
			}
		})
	}
}

func TestConnectSpeculativeTLSRejectionDoesNotReplayBasic(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	address := listener.Addr().String()
	client := hookClient(t, Config{
		Proxy: "http://" + address, ConnectStrategy: ConnectSpeculativeTLS,
		ProxyCredentials: &ProxyCredentials{Username: "user", Password: "secret"},
		ConnectHeaders: []ConnectHeader{
			ConnectProxyAuthorization("proxy-authorization"),
			ConnectAuthority("Host"),
		},
		RetryPolicy: RetryPolicy{Connection: &ConnectionRetry{Maximum: 2}},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := listener.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- func() error {
			conn, err := listener.AcceptTCP()
			if err != nil {
				return err
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
				return err
			}
			reader := bufio.NewReader(io.LimitReader(conn, 64*1024))
			head, err := requestBodyHead(reader)
			if err != nil {
				return err
			}
			want := "CONNECT " + address + " HTTP/1.1\r\nproxy-authorization: Basic dXNlcjpzZWNyZXQ=\r\nHost: " + address + "\r\n\r\n"
			if head != want {
				return fmt.Errorf("initial CONNECT = %q, want %q", head, want)
			}
			if err := peekProxyClientHello(reader); err != nil {
				return err
			}
			if _, err := io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"loopback\"\r\nContent-Length: 0\r\n\r\n"); err != nil {
				return err
			}
			rest, err := io.ReadAll(reader)
			if bytes.Contains(rest, []byte("CONNECT ")) {
				return errors.New("client replayed CONNECT on the rejected proxy socket")
			}
			var readError net.Error
			if err != nil && (!errors.As(err, &readError) || readError.Timeout()) {
				return fmt.Errorf("wait for rejected proxy socket to close: %w", err)
			}
			return nil
		}()
	}()
	response, err := client.Do(ctx, Request{Method: http.MethodGet, URL: "https://" + address + "/rejected"})
	if response != nil {
		_ = response.Body.Close()
	}
	var failure *Error
	if !errors.As(err, &failure) || failure.Kind != "proxy" {
		t.Errorf("rejected CONNECT = %v, want proxy error", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("rejected CONNECT control did not finish", ctx.Err())
	}
	if err := listener.SetDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.AcceptTCP(); err == nil {
		_ = conn.Close()
		t.Error("client opened a second proxy socket after rejecting CONNECT")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
}
