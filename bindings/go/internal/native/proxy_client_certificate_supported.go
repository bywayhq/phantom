//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"sync"

	"github.com/ebitengine/purego"
)

var proxyClientCertificateLibrary struct {
	once sync.Once
	err  error
}

func checkProxyClientCertificateVersion(resolve func(string) (uintptr, error), version func(uintptr) (uint64, error)) error {
	entry, err := resolve("phantom_go_proxy_client_certificate_version")
	if err != nil || entry == 0 {
		return &Failure{Kind: "native_proxy_client_certificate_unavailable", Cause: err}
	}
	value, err := version(entry)
	if err != nil || value != 1 {
		return &Failure{Kind: "native_proxy_client_certificate_abi_mismatch", Cause: err}
	}
	return nil
}

func LoadProxyClientCertificate() error {
	if err := Load(); err != nil {
		return err
	}
	proxyClientCertificateLibrary.once.Do(func() {
		proxyClientCertificateLibrary.err = checkProxyClientCertificateVersion(
			func(name string) (uintptr, error) { return nativeSymbol(library.handle, name) },
			func(address uintptr) (uint64, error) {
				value, _, _ := purego.SyscallN(address)
				return uint64(value), nil
			},
		)
	})
	return proxyClientCertificateLibrary.err
}
