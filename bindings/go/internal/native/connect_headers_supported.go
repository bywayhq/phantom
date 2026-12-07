//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"sync"

	"github.com/ebitengine/purego"
)

var connectHeadersLibrary struct {
	once sync.Once
	err  error
}

func checkConnectHeadersVersion(resolve func(string) (uintptr, error), version func(uintptr) (uint64, error)) error {
	entry, err := resolve("phantom_go_connect_headers_version")
	if err != nil || entry == 0 {
		return &Failure{Kind: "native_connect_headers_unavailable", Cause: err}
	}
	value, err := version(entry)
	if err != nil || value != 1 {
		return &Failure{Kind: "native_connect_headers_abi_mismatch", Cause: err}
	}
	return nil
}

func LoadConnectHeaders() error {
	if err := Load(); err != nil {
		return err
	}
	connectHeadersLibrary.once.Do(func() {
		connectHeadersLibrary.err = checkConnectHeadersVersion(
			func(name string) (uintptr, error) { return nativeSymbol(library.handle, name) },
			func(address uintptr) (uint64, error) {
				value, _, _ := purego.SyscallN(address)
				return uint64(value), nil
			},
		)
	})
	return connectHeadersLibrary.err
}
