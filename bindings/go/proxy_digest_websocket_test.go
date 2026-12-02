package phantom

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestDigestProxyAuthenticatesWebSocketTunnel(t *testing.T) {
	const nonce = "websocket-nonce"
	url, done, _ := websocketPeer(t, func(_ net.Conn, peer *bufio.ReadWriter, r *http.Request) error {
		if r.Header.Get("Proxy-Authorization") != "" {
			return fmt.Errorf("proxy authorization reached the WebSocket origin")
		}
		if err := writeWebSocketFrame(peer, 1, true, []byte("route")); err != nil {
			return err
		}
		return peer.Flush()
	})
	target := strings.TrimPrefix(url, "ws://")
	proxy := newHTTPSH2ProxyPeer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != target {
			t.Errorf("unexpected WebSocket proxy target: %s %s", r.Method, r.Host)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		value := r.Header.Get("Proxy-Authorization")
		if value == "" {
			w.Header().Set("Proxy-Authenticate", digestProxyChallenge("SHA-256", nonce, false))
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		proof, err := verifyDigestProxyAuthorization(value, r.Method, target, "SHA-256", nonce)
		if err != nil {
			t.Errorf("WebSocket proxy authentication: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Proxy-Authentication-Info", proof.information)
		relayHTTPSH2ProxyConnect(w, r, target)
	})
	client := hookClient(t, Config{ProxyAdditionalRootsDER: [][]byte{proxy.Certificate().Raw}})
	websocketRouteOpening(t, client, url, WebSocketOptions{
		Protocol: "h1", Proxy: &proxy.URL, ProxyProtocol: ProxyHTTP2,
		ProxyDigestCredentials: &ProxyDigestCredentials{Username: digestProxyUsername, Password: digestProxyPassword},
	})
	awaitWebSocketPeer(t, done)
}
