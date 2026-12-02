package phantom

import "github.com/bywayhq/phantom/bindings/go/internal/native"

// ConnectUDPTransport selects the HTTP transport to the CONNECT-UDP proxy.
// Its zero value selects HTTP/3.
type ConnectUDPTransport string

const (
	ConnectUDPHTTP1 ConnectUDPTransport = "h1"
	ConnectUDPHTTP2 ConnectUDPTransport = "h2"
	ConnectUDPHTTP3 ConnectUDPTransport = "h3"
)

// ConnectUDPProxy selects a CONNECT-UDP proxy by URI template. Credentials
// supply HTTP Basic authentication when present.
type ConnectUDPProxy struct {
	Template    string              `json:"template"`
	Transport   ConnectUDPTransport `json:"transport,omitempty"`
	Credentials *ProxyCredentials   `json:"credentials,omitempty"`
}

func (transport ConnectUDPTransport) code() uint64 {
	switch transport {
	case "", ConnectUDPHTTP3:
		return 1
	case ConnectUDPHTTP2:
		return 2
	case ConnectUDPHTTP1:
		return 3
	default:
		return 0
	}
}

func validateConnectUDP(proxy *ConnectUDPProxy, conflicting bool) error {
	if proxy == nil {
		return nil
	}
	if conflicting {
		return &Error{Kind: "conflicting_proxy_route"}
	}
	if proxy.Template == "" {
		return &Error{Kind: "invalid_connect_udp_proxy"}
	}
	if proxy.Transport.code() == 0 {
		return &Error{Kind: "invalid_connect_udp_transport"}
	}
	return nil
}

func connectUDPCommandValues(values []string, proxy *ConnectUDPProxy) []string {
	if proxy == nil {
		return values
	}
	values = append(values, proxy.Template, string(proxy.Transport))
	if proxy.Credentials != nil {
		values = append(values, proxy.Credentials.Username, proxy.Credentials.Password)
	}
	return values
}

func loadConnectUDP(selected bool) error {
	if !selected {
		return nil
	}
	if err := ensureNativeIdentity(); err != nil {
		return err
	}
	return nativeBoundaryError(native.LoadConnectUDP())
}
