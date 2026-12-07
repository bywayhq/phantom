package phantom

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func relayHTTPSHTTP1ProxyConnect(t *testing.T, w http.ResponseWriter, r *http.Request, target string) {
	t.Helper()
	if r.ProtoMajor != 1 || r.Method != http.MethodConnect || r.Host != target {
		t.Errorf("unexpected HTTPS HTTP/1 proxy request: %s %s %s", r.Proto, r.Method, r.Host)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	conn, stream, err := http.NewResponseController(w).Hijack()
	if err != nil {
		t.Error(err)
		return
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Error(err)
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		t.Error(err)
		return
	}
	if err := relayHTTP1ProxyConnect(conn, stream.Reader, target); err != nil {
		t.Error(err)
	}
}

func verifiedClientIdentity(state *tls.ConnectionState, identity clientIdentityFixture) bool {
	return state != nil && len(state.VerifiedChains) != 0 && len(state.PeerCertificates) != 0 &&
		bytes.Equal(state.PeerCertificates[0].Raw, identity.leaf)
}

func TestProxyClientCertificateSeparatesProxyAndOrigin(t *testing.T) {
	defaultIdentity := newClientIdentityFixture(t)
	overrideIdentity := newClientIdentityFixture(t)
	originIdentity := newClientIdentityFixture(t)
	for _, test := range []struct {
		name     string
		protocol ProxyProtocol
	}{
		{"h1", ""},
		{"h2", ProxyHTTP2},
	} {
		t.Run(test.name, func(t *testing.T) {
			var originHits atomic.Int32
			origin := clientIdentityPeer(t, originIdentity, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !verifiedClientIdentity(r.TLS, originIdentity) {
					t.Error("origin did not verify its own client identity")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				originHits.Add(1)
				w.Header().Set("Connection", "close")
				_, _ = io.WriteString(w, r.URL.RequestURI())
			}))
			target := origin.Listener.Addr().String()
			type observation struct{ method, identity, connection string }
			var mu sync.Mutex
			var proxySeen []observation
			proxyHandler := func(w http.ResponseWriter, r *http.Request) {
				var identity string
				switch {
				case verifiedClientIdentity(r.TLS, defaultIdentity):
					identity = "default"
				case verifiedClientIdentity(r.TLS, overrideIdentity):
					identity = "override"
				default:
					t.Error("proxy did not verify a proxy client identity")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				mu.Lock()
				proxySeen = append(proxySeen, observation{r.Method, identity, r.RemoteAddr})
				mu.Unlock()
				if r.ProtoMajor == 2 && r.Method == http.MethodGet && r.Host == target && r.URL.RequestURI() == "/forward" {
					_, _ = io.WriteString(w, "forwarded")
					return
				}
				if test.protocol == ProxyHTTP2 {
					relayHTTPSH2ProxyConnect(w, r, target)
				} else {
					relayHTTPSHTTP1ProxyConnect(t, w, r, target)
				}
			}
			var proxy *httptest.Server
			if test.protocol == ProxyHTTP2 {
				proxy = newHTTPSH2ProxyPeer(t, proxyHandler, defaultIdentity, overrideIdentity)
			} else {
				proxy = clientIdentityPeer(t, defaultIdentity, false, http.HandlerFunc(proxyHandler))
			}
			proxyOwner := defaultIdentity.parse(t, true)
			originOwner := originIdentity.parse(t, false)
			client := hookClient(t, Config{
				Proxy: proxy.URL, ProxyProtocol: test.protocol, ProxyClientCertificate: proxyOwner,
				ClientCertificate:       originOwner,
				AdditionalRootsDER:      [][]byte{origin.Certificate().Raw},
				ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw},
			})
			for _, owner := range []*ClientCertificate{proxyOwner, originOwner} {
				if err := owner.Close(); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			checkRequestOptionsResponse(t, ctx, client, Request{Method: http.MethodGet, URL: origin.URL + "/configured"}, "h1", "/configured")
			wantProxy := []observation{{method: http.MethodConnect, identity: "default"}}
			wantOriginHits := int32(1)
			if test.protocol == ProxyHTTP2 {
				request := Request{
					Method: http.MethodGet, URL: origin.URL + "/override", Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2,
					ProxyClientCertificate: overrideIdentity.parse(t, false),
				}
				checkRequestOptionsResponse(t, ctx, client, request, "h1", "/override")
				checkRequestOptionsResponse(t, ctx, client, Request{Method: http.MethodGet, URL: origin.URL + "/inherited"}, "h1", "/inherited")
				request.Protocol = "h2"
				request.URL = "http://" + target + "/forward"
				checkRequestOptionsResponse(t, ctx, client, request, "h2", "forwarded")
				response, err := client.Do(ctx, Request{
					Method: http.MethodGet, URL: origin.URL + "/unauthenticated", Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2,
				})
				if response != nil {
					_ = response.Body.Close()
				}
				if kind(err) != "proxy" {
					t.Fatalf("same proxy without a client certificate returned %v, want proxy error", err)
				}
				wantProxy = append(wantProxy,
					observation{method: http.MethodConnect, identity: "override"},
					observation{method: http.MethodConnect, identity: "default"},
					observation{method: http.MethodGet, identity: "override"},
				)
				wantOriginHits = 3
			}
			mu.Lock()
			seen := slices.Clone(proxySeen)
			mu.Unlock()
			if !slices.EqualFunc(seen, wantProxy, func(got, want observation) bool {
				return got.method == want.method && got.identity == want.identity
			}) || originHits.Load() != wantOriginHits {
				t.Fatalf("proxy saw %+v and origin handled %d; want proxy %+v and %d origin requests", seen, originHits.Load(), wantProxy, wantOriginHits)
			}
			if test.protocol == ProxyHTTP2 && seen[0].connection == seen[1].connection {
				t.Error("different proxy client identities used the same HTTP/2 connection")
			}
		})
	}
}
