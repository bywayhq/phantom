package phantom

import (
	"strings"
	"unicode/utf8"
)

func proxyClientCertificateID(certificate *ClientCertificate, proxy *string) (uint64, error) {
	if certificate == nil {
		return 0, nil
	}
	if proxy == nil || !strings.HasPrefix(*proxy, "https://") {
		return 0, &Error{Kind: "invalid_proxy_client_certificate"}
	}
	if len(*proxy) > maxRequestText {
		return 0, &Error{Kind: "input_limit"}
	}
	if !utf8.ValidString(*proxy) {
		return 0, &Error{Kind: "invalid_proxy_client_certificate"}
	}
	id := certificate.id.Load()
	if id == 0 {
		return 0, &Error{Kind: "client_certificate_closed"}
	}
	return id, nil
}
