package phantom

import (
	"strings"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

// ProxyProtocol selects the transport to an explicitly configured proxy. Its
// zero value keeps the existing transport for the selected proxy scheme.
type ProxyProtocol string

// ProxyHTTP2 requires HTTP/2 to an explicitly selected https:// proxy.
const ProxyHTTP2 ProxyProtocol = "h2"

func validateProxyProtocol(protocol ProxyProtocol, proxy *string) error {
	if protocol != "" && (protocol != ProxyHTTP2 || proxy == nil || !strings.HasPrefix(*proxy, "https://")) {
		return &Error{Kind: "invalid_proxy_protocol"}
	}
	return nil
}

func loadProxyProtocol(protocol ProxyProtocol) error {
	if protocol == "" {
		return nil
	}
	if err := ensureNativeIdentity(); err != nil {
		return err
	}
	return nativeBoundaryError(native.LoadProxyProtocol())
}
