//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

var requestOptionsLibrary struct {
	once   sync.Once
	submit uintptr
	err    error
}

func bindRequestOptionsSymbols(resolve func(string) (uintptr, error), version func(uintptr) (uint64, error)) (uintptr, error) {
	entry, err := resolve("phantom_go_request_options_version")
	if err != nil || entry == 0 {
		return 0, &Failure{Kind: "native_request_options_unavailable", Cause: err}
	}
	submit, err := resolve("phantom_go_request_with_options")
	if err != nil || submit == 0 {
		return 0, &Failure{Kind: "native_request_options_unavailable", Cause: err}
	}
	value, err := version(entry)
	if err != nil || value != 1 {
		return 0, &Failure{Kind: "native_request_options_abi_mismatch", Cause: err}
	}
	return submit, nil
}

func LoadRequestOptions() error {
	if err := loadHot(); err != nil {
		return err
	}
	requestOptionsLibrary.once.Do(func() {
		requestOptionsLibrary.submit, requestOptionsLibrary.err = bindRequestOptionsSymbols(
			func(name string) (uintptr, error) { return nativeSymbol(library.handle, name) },
			func(address uintptr) (uint64, error) {
				value, _, _ := purego.SyscallN(address)
				return uint64(value), nil
			},
		)
	})
	return requestOptionsLibrary.err
}

func SubmitWithOptions(request *Request, body []byte, options *RequestOptions, reply *Reply) error {
	if err := LoadRequestOptions(); err != nil {
		return err
	}
	valid, _, _ := purego.SyscallN(requestOptionsLibrary.submit, uintptr(unsafe.Pointer(request)), uintptr(unsafe.Pointer(unsafe.SliceData(body))), uintptr(len(body)), uintptr(unsafe.Pointer(options)), uintptr(unsafe.Pointer(reply)))
	runtime.KeepAlive(request)
	runtime.KeepAlive(body)
	runtime.KeepAlive(options)
	runtime.KeepAlive(reply)
	if valid != 1 {
		return &Failure{Kind: "native_abi"}
	}
	return nil
}
