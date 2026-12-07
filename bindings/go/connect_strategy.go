package phantom

import (
	"strings"
)

// ConnectStrategy controls when origin TLS starts on an ordinary HTTP/1.1
// proxy route. The zero value selects ConnectSequential.
type ConnectStrategy string

const (
	// ConnectSequential waits for the proxy to accept CONNECT before sending origin TLS.
	ConnectSequential ConnectStrategy = ""
	// ConnectSpeculativeTLS sends initial origin TLS alongside CONNECT for HTTPS
	// and WSS. When Basic is configured, the first CONNECT includes credentials.
	// A rejected CONNECT ends the attempt without a challenge retry.
	ConnectSpeculativeTLS ConnectStrategy = "speculative_tls"
)

func validateConnectStrategy(strategy ConnectStrategy, proxy *string, protocol ProxyProtocol, digest *ProxyDigestCredentials) error {
	if strategy != ConnectSequential && (strategy != ConnectSpeculativeTLS || protocol != "" || digest != nil || proxy == nil ||
		(!strings.HasPrefix(*proxy, "http://") && !strings.HasPrefix(*proxy, "https://"))) {
		return &Error{Kind: "invalid_connect_strategy"}
	}
	return nil
}
