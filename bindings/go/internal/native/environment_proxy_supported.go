//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"sync"

	"github.com/ebitengine/purego"
)

var loadEnvironmentProxy = sync.OnceValue(func() error {
	entry, err := nativeSymbol(library.handle, "phantom_go_environment_proxy_version")
	if err != nil || entry == 0 {
		return &Failure{Kind: "native_environment_proxy_unavailable", Cause: err}
	}
	version, _, _ := purego.SyscallN(entry)
	if version != 1 {
		return &Failure{Kind: "native_environment_proxy_abi_mismatch"}
	}
	return nil
})

func LoadEnvironmentProxy() error {
	if err := Load(); err != nil {
		return err
	}
	return loadEnvironmentProxy()
}
