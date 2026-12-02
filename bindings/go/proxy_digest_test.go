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
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const digestProxyPath = "/a/%2e%2e/final?value=%2f"

func readDigestProxyRequest(reader *bufio.Reader, target string) ([]string, error) {
	request, err := http.ReadRequest(reader)
	if err != nil {
		return nil, err
	}
	defer request.Body.Close()
	if request.Proto != "HTTP/1.1" || request.Method != http.MethodGet || request.RequestURI != target {
		return nil, fmt.Errorf("proxy request = %s %s %s; want GET %s HTTP/1.1", request.Method, request.RequestURI, request.Proto, target)
	}
	return request.Header.Values("Proxy-Authorization"), nil
}

func writeDigestProxyChallenge(w http.ResponseWriter, algorithm, nonce string) {
	w.Header().Set("Proxy-Authenticate", digestProxyChallenge(algorithm, nonce, false))
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusProxyAuthRequired)
}

func digestForwardingOrigin(t *testing.T) string {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("forwarded request reached the direct origin")
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(origin.Close)
	return origin.URL
}

func TestDigestProxyForwardingStaleReplay(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != digestProxyPath || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Authorization") != "" {
			t.Error("direct origin received the wrong target or proxy credentials")
		}
		_, _ = io.WriteString(w, "direct")
	}))
	t.Cleanup(origin.Close)
	target := origin.URL + digestProxyPath
	proxy, done := requestBodyPeer(t, func(connection net.Conn, reader *bufio.Reader) error {
		fields, err := readDigestProxyRequest(reader, target)
		if err != nil {
			return err
		}
		if len(fields) != 0 {
			return errors.New("Digest credentials sent before a challenge")
		}
		var firstClientNonce string
		for _, challenge := range []struct {
			nonce string
			stale bool
		}{
			{"first,nonce", false},
			{"second,nonce", true},
		} {
			if _, err := fmt.Fprintf(connection, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: %s\r\nContent-Length: 0\r\n\r\n",
				digestProxyChallenge("SHA-256", challenge.nonce, challenge.stale)); err != nil {
				return err
			}
			fields, err := readDigestProxyRequest(reader, target)
			if err != nil {
				return err
			}
			if len(fields) != 1 {
				return fmt.Errorf("proxy received %d authorization headers; want one", len(fields))
			}
			proof, err := verifyDigestProxyAuthorization(fields[0], http.MethodGet, target, "SHA-256", challenge.nonce)
			if err != nil {
				return err
			}
			if proof.count != "00000001" || firstClientNonce == proof.cnonce {
				return errors.New("Digest stale replay did not reset the nonce count or client nonce")
			}
			if !challenge.stale {
				firstClientNonce = proof.cnonce
				continue
			}
			_, err = fmt.Fprintf(connection, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nProxy-Authentication-Info: %s\r\n\r\nok", proof.information)
			return err
		}
		return errors.New("Digest stale replay did not run")
	})
	client := hookClient(t, Config{
		Proxy: proxy, ProxyDigestCredentials: &ProxyDigestCredentials{Username: digestProxyUsername, Password: digestProxyPassword},
	})
	ctx := context.Background()
	checkRequestOptionsResponse(t, ctx, client, Request{Method: http.MethodGet, URL: target}, "h1", "ok")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("HTTP/1 Digest proxy did not settle")
	}
	direct := ""
	checkRequestOptionsResponse(t, ctx, client, Request{Method: http.MethodGet, URL: target, Proxy: &direct}, "h1", "direct")
}

func TestDigestProxyHTTPSH2ForwardingOverride(t *testing.T) {
	for _, test := range []struct {
		name       string
		validProof bool
	}{
		{"valid proof", true},
		{"invalid proof", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			origin := digestForwardingOrigin(t)
			authority := strings.TrimPrefix(origin, "http://")
			var hits atomic.Int32
			var challengedConnection atomic.Uint64
			proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.Host != authority || r.RequestURI != digestProxyPath {
					t.Errorf("forwarded request = %s %s %s", r.Method, r.Host, r.RequestURI)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				fields := r.Header.Values("Proxy-Authorization")
				id := r.Context().Value(httpsH2ProxyConnectionKey{}).(httpsH2ProxyConnection).id
				switch hits.Add(1) {
				case 1:
					if len(fields) != 0 {
						t.Error("HTTP/2 Digest credentials sent before challenge")
					}
					challengedConnection.Store(id)
					writeDigestProxyChallenge(w, "SHA-256", "first")
				case 2:
					if len(fields) != 1 || challengedConnection.Load() != id {
						t.Error("Digest replay did not carry one authorization on the challenged connection")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					proof, err := verifyDigestProxyAuthorization(fields[0], http.MethodGet, digestProxyPath, "SHA-256", "first")
					if err != nil || proof.count != "00000001" {
						t.Errorf("HTTP/2 Digest replay: proof count=%s error=%v", proof.count, err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					information := proof.information
					if !test.validProof {
						information = fmt.Sprintf("rspauth=\"%064x\", qop=auth, cnonce=%q, nc=%s", 0, proof.cnonce, proof.count)
					}
					w.Header().Set("Proxy-Authentication-Info", information)
					_, _ = io.WriteString(w, "ok")
				default:
					t.Error("unexpected extra HTTP/2 Digest attempt")
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			client := hookClient(t, Config{ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw}})
			request := Request{
				Method: http.MethodGet, URL: origin + digestProxyPath, Protocol: "h2",
				Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2,
				ProxyDigestCredentials: &ProxyDigestCredentials{Username: digestProxyUsername, Password: digestProxyPassword},
			}
			if test.validProof {
				checkRequestOptionsResponse(t, context.Background(), client, request, "h2", "ok")
			} else {
				response, err := client.Do(context.Background(), request)
				if response != nil {
					_, err = response.Body.ReadAll(2)
				}
				if kind(err) != "proxy" {
					t.Fatalf("wrong rspauth error = %v; want proxy rejection", err)
				}
			}
			if hits.Load() != 2 {
				t.Fatalf("HTTP/2 proxy received %d attempts; want 2", hits.Load())
			}
		})
	}
}

func TestDigestProxyMD5RequiresOptIn(t *testing.T) {
	for _, test := range []struct {
		name    string
		allow   bool
		wantHit int32
	}{
		{"SHA-2 only", false, 1},
		{"legacy MD5 enabled", true, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			target := digestForwardingOrigin(t) + "/legacy"
			var hits atomic.Int32
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.RequestURI != target {
					t.Errorf("MD5 proxy target = %s; want %s", r.RequestURI, target)
				}
				fields := r.Header.Values("Proxy-Authorization")
				if hits.Add(1) == 1 {
					if len(fields) != 0 {
						t.Error("MD5 credentials sent before challenge")
					}
					writeDigestProxyChallenge(w, "MD5", "legacy")
					return
				}
				if !test.allow || len(fields) != 1 {
					t.Error("unexpected MD5 authentication attempt")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				proof, err := verifyDigestProxyAuthorization(fields[0], http.MethodGet, target, "MD5", "legacy")
				if err != nil || proof.count != "00000001" {
					t.Errorf("MD5 authorization: proof count=%s error=%v", proof.count, err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Proxy-Authentication-Info", proof.information)
				_, _ = io.WriteString(w, "ok")
			}))
			t.Cleanup(proxy.Close)
			credentials := &ProxyDigestCredentials{Username: digestProxyUsername, Password: digestProxyPassword, AllowLegacyMD5: test.allow}
			client := hookClient(t, Config{Proxy: proxy.URL, ProxyDigestCredentials: credentials})
			request := Request{Method: http.MethodGet, URL: target}
			if test.allow {
				checkRequestOptionsResponse(t, context.Background(), client, request, "h1", "ok")
			} else {
				response, err := client.Do(context.Background(), request)
				if response != nil {
					_ = response.Body.Close()
				}
				if kind(err) != "proxy" {
					t.Fatalf("MD5-only challenge error = %v; want proxy rejection", err)
				}
			}
			if hits.Load() != test.wantHit {
				t.Fatalf("MD5 proxy received %d attempts; want %d", hits.Load(), test.wantHit)
			}
		})
	}
}

func TestDigestProxyCONNECTKeepsAuthorizationOutOfOrigin(t *testing.T) {
	var originHits atomic.Int32
	origin := tlsPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		if r.Proto != "HTTP/1.1" || r.RequestURI != "/through-tunnel" ||
			r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Authorization") != "" {
			t.Error("TLS origin received the wrong request or proxy credentials")
		}
		_, _ = io.WriteString(w, "origin")
	}))
	target := strings.TrimPrefix(origin.URL, "https://")
	var proxyHits atomic.Int32
	proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != target {
			t.Errorf("CONNECT target = %s %s; want %s", r.Method, r.Host, target)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fields := r.Header.Values("Proxy-Authorization")
		if proxyHits.Add(1) == 1 {
			if len(fields) != 0 {
				t.Error("CONNECT Digest credentials sent before challenge")
				w.WriteHeader(http.StatusBadRequest)
			} else {
				writeDigestProxyChallenge(w, "SHA-256", "connect")
			}
			return
		}
		if len(fields) != 1 {
			t.Error("CONNECT did not carry one Digest authorization")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		proof, err := verifyDigestProxyAuthorization(fields[0], http.MethodConnect, target, "SHA-256", "connect")
		if err != nil || proof.count != "00000001" {
			t.Errorf("CONNECT Digest replay: proof count=%s error=%v", proof.count, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Proxy-Authentication-Info", proof.information)
		relayHTTPSH2ProxyConnect(w, r, target)
	})
	client := hookClient(t, Config{
		Proxy: proxy.URL, ProxyProtocol: ProxyHTTP2,
		ProxyDigestCredentials: &ProxyDigestCredentials{Username: digestProxyUsername, Password: digestProxyPassword},
		AdditionalRootsDER:     [][]byte{origin.Certificate().Raw}, ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw},
	})
	checkRequestOptionsResponse(t, context.Background(), client, Request{Method: http.MethodGet, URL: origin.URL + "/through-tunnel"}, "h1", "origin")
	if proxyHits.Load() != 2 || originHits.Load() != 1 {
		t.Fatalf("CONNECT proxy/origin requests = %d/%d; want 2/1", proxyHits.Load(), originHits.Load())
	}
}
