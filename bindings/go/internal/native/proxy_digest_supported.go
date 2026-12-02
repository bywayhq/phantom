//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"sync"

	"github.com/ebitengine/purego"
)

var proxyDigestLibrary struct {
	once sync.Once
	err  error
}

func checkProxyDigestVersion(resolve func(string) (uintptr, error), version func(uintptr) (uint64, error)) error {
	entry, err := resolve("phantom_go_proxy_digest_version")
	if err != nil || entry == 0 {
		return &Failure{Kind: "native_proxy_digest_unavailable", Cause: err}
	}
	value, err := version(entry)
	if err != nil || value != 1 {
		return &Failure{Kind: "native_proxy_digest_abi_mismatch", Cause: err}
	}
	return nil
}

func LoadProxyDigest() error {
	if err := Load(); err != nil {
		return err
	}
	proxyDigestLibrary.once.Do(func() {
		proxyDigestLibrary.err = checkProxyDigestVersion(
			func(name string) (uintptr, error) { return nativeSymbol(library.handle, name) },
			func(address uintptr) (uint64, error) {
				value, _, _ := purego.SyscallN(address)
				return uint64(value), nil
			},
		)
	})
	return proxyDigestLibrary.err
}
