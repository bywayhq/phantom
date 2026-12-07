package phantom

import (
	"encoding/json"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

type proxyRouteInput struct {
	proxy       *string
	protocol    ProxyProtocol
	basic       *ProxyCredentials
	digest      *ProxyDigestCredentials
	headers     []ConnectHeader
	strategy    ConnectStrategy
	certificate *ClientCertificate
	connectUDP  *ConnectUDPProxy
}

type preparedProxyRoute struct {
	certificateID uint64
	headerBytes   int
	capabilities  proxyCapabilities
}

type proxyCapabilities uint8

type proxyRouteOptions struct {
	Proxy                  string          `json:"proxy"`
	ConnectHeaders         []ConnectHeader `json:"connect_headers,omitempty"`
	ProxyClientCertificate uint64          `json:"proxy_client_certificate,omitempty"`
}

const (
	proxyCertificateCapability proxyCapabilities = 1 << iota
	proxyStrategyCapability
	proxyHeadersCapability
	proxyUDPCapability
	proxyDigestCapability
	proxyHTTP2Capability
	proxyEnvironmentCapability
)

func explicitProxy(proxy string) *string {
	if proxy == "" {
		return nil
	}
	return &proxy
}

func prepareProxyRoute(input proxyRouteInput, headerBudget int) (preparedProxyRoute, error) {
	var result preparedProxyRoute
	if input.connectUDP != nil {
		conflicting := input.proxy != nil || input.protocol != "" ||
			input.basic != nil || input.digest != nil || input.headers != nil ||
			input.strategy != ConnectSequential || input.certificate != nil
		if err := validateConnectUDP(input.connectUDP, conflicting); err != nil {
			return result, err
		}
		result.capabilities = proxyUDPCapability
		return result, nil
	}

	id, err := proxyClientCertificateID(input.certificate, input.proxy)
	if err != nil {
		return result, err
	}
	if err := validateConnectStrategy(input.strategy, input.proxy, input.protocol, input.digest); err != nil {
		return result, err
	}
	headerBytes, err := validateConnectHeaders(input.headers, input.proxy, input.basic != nil || input.digest != nil)
	if err != nil {
		return result, err
	}
	if headerBytes > headerBudget {
		return result, &Error{Kind: "input_limit"}
	}
	if err := validateProxyDigest(input.digest, input.proxy, input.basic); err != nil {
		return result, err
	}
	if err := validateProxyProtocol(input.protocol, input.proxy); err != nil {
		return result, err
	}

	result.certificateID = id
	result.headerBytes = headerBytes
	if id != 0 {
		result.capabilities |= proxyCertificateCapability
	}
	if input.strategy != ConnectSequential {
		result.capabilities |= proxyStrategyCapability
	}
	if input.headers != nil {
		result.capabilities |= proxyHeadersCapability
	}
	if input.digest != nil {
		result.capabilities |= proxyDigestCapability
	}
	if input.protocol == ProxyHTTP2 {
		result.capabilities |= proxyHTTP2Capability
	}
	return result, nil
}

func (capabilities proxyCapabilities) load() error {
	if capabilities == 0 {
		return nil
	}
	if err := ensureNativeIdentity(); err != nil {
		return err
	}
	for _, capability := range [...]struct {
		flag proxyCapabilities
		load func() error
	}{
		{proxyCertificateCapability, native.LoadProxyClientCertificate},
		{proxyStrategyCapability, native.LoadConnectStrategy},
		{proxyHeadersCapability, native.LoadConnectHeaders},
		{proxyUDPCapability, native.LoadConnectUDP},
		{proxyDigestCapability, native.LoadProxyDigest},
		{proxyHTTP2Capability, native.LoadProxyProtocol},
		{proxyEnvironmentCapability, native.LoadEnvironmentProxy},
	} {
		if capabilities&capability.flag != 0 {
			if err := nativeBoundaryError(capability.load()); err != nil {
				return err
			}
		}
	}
	return nil
}

func marshalProxyRouteOptions(proxy string, headers []ConnectHeader, certificate uint64, remaining int) (native.Span, error) {
	data, err := json.Marshal(proxyRouteOptions{Proxy: proxy, ConnectHeaders: headers, ProxyClientCertificate: certificate})
	if err != nil {
		return native.Span{}, &Error{Kind: "invalid_connect_headers"}
	}
	if len(data) > remaining {
		return native.Span{}, &Error{Kind: "input_limit"}
	}
	// Span.Pointer retains the bytes until synchronous submit.
	return native.BorrowedBytes(data), nil
}
