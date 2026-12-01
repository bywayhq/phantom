//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

type eventSourceRedirectBindings struct{ open uintptr }

var eventSourceRedirectLibrary struct {
	once sync.Once
	eventSourceRedirectBindings
	err error
}

func bindEventSourceRedirectSymbols(resolve func(string) (uintptr, error), version func(uintptr) (uint64, error)) (eventSourceRedirectBindings, error) {
	var result eventSourceRedirectBindings
	entry, err := resolve("phantom_go_event_source_redirect_version")
	if err != nil || entry == 0 {
		return result, &Failure{Kind: "native_event_source_redirect_unavailable", Cause: err}
	}
	result.open, err = resolve("phantom_go_event_source_redirect_open")
	if err != nil || result.open == 0 {
		return eventSourceRedirectBindings{}, &Failure{Kind: "native_event_source_redirect_unavailable", Cause: err}
	}
	value, err := version(entry)
	if err != nil || value != 1 {
		return eventSourceRedirectBindings{}, &Failure{Kind: "native_event_source_redirect_abi_mismatch", Cause: err}
	}
	return result, nil
}

func LoadEventSourceRedirects() error {
	if err := LoadEventSource(); err != nil {
		return err
	}
	eventSourceRedirectLibrary.once.Do(func() {
		eventSourceRedirectLibrary.eventSourceRedirectBindings, eventSourceRedirectLibrary.err = bindEventSourceRedirectSymbols(
			func(name string) (uintptr, error) { return nativeSymbol(library.handle, name) },
			func(address uintptr) (uint64, error) {
				value, _, _ := purego.SyscallN(address)
				return uint64(value), nil
			},
		)
	})
	return eventSourceRedirectLibrary.err
}

func EventSourceRedirectOpen(opening *EventSourceOpening, options *EventSourceRedirectOptions, reply *EventSourceHooksReply) error {
	if err := LoadEventSourceRedirects(); err != nil {
		return err
	}
	valid, _, _ := purego.SyscallN(eventSourceRedirectLibrary.open, uintptr(unsafe.Pointer(opening)), uintptr(unsafe.Pointer(options)), uintptr(unsafe.Pointer(reply)))
	runtime.KeepAlive(opening)
	runtime.KeepAlive(options)
	runtime.KeepAlive(reply)
	if valid != 1 {
		return &Failure{Kind: "native_abi"}
	}
	return nil
}
