//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

type dnsBindings struct{ clock, create, control, poll, reply, cause uintptr }

var dnsLibrary struct {
	once sync.Once
	dnsBindings
	err error
}

func bindDNSSymbols(resolve func(string) (uintptr, error), version func(uintptr) (uint64, error)) (dnsBindings, error) {
	var result dnsBindings
	var entry uintptr
	for _, symbol := range []struct {
		name    string
		address *uintptr
	}{
		{"phantom_go_caller_dns_version", &entry}, {"phantom_go_caller_dns_clock", &result.clock},
		{"phantom_go_caller_dns_new", &result.create}, {"phantom_go_caller_dns_control", &result.control},
		{"phantom_go_caller_dns_poll", &result.poll}, {"phantom_go_caller_dns_reply", &result.reply}, {"phantom_go_caller_dns_cause", &result.cause},
	} {
		address, err := resolve(symbol.name)
		if err != nil || address == 0 {
			return dnsBindings{}, &Failure{Kind: "native_dns_unavailable", Cause: err}
		}
		*symbol.address = address
	}
	value, err := version(entry)
	if err != nil || value != 2 {
		return dnsBindings{}, &Failure{Kind: "native_dns_abi_mismatch", Cause: err}
	}
	return result, nil
}
func LoadDNS() error {
	if err := loadHot(); err != nil {
		return err
	}
	dnsLibrary.once.Do(func() {
		dnsLibrary.dnsBindings, dnsLibrary.err = bindDNSSymbols(func(name string) (uintptr, error) { return nativeSymbol(library.handle, name) }, func(address uintptr) (uint64, error) { v, _, _ := purego.SyscallN(address); return uint64(v), nil })
	})
	return dnsLibrary.err
}
func DNSClock(reply *Reply) error {
	if err := LoadDNS(); err != nil {
		return err
	}
	valid, _, _ := purego.SyscallN(dnsLibrary.clock, uintptr(unsafe.Pointer(reply)))
	runtime.KeepAlive(reply)
	if valid != 1 {
		return &Failure{Kind: "native_abi"}
	}
	return nil
}
func DNSNew(timeout, maximum uint64, reply *Reply) error {
	if err := LoadDNS(); err != nil {
		return err
	}
	valid, _, _ := purego.SyscallN(dnsLibrary.create, uintptr(timeout), uintptr(maximum), uintptr(unsafe.Pointer(reply)))
	runtime.KeepAlive(reply)
	if valid != 1 {
		return &Failure{Kind: "native_abi"}
	}
	return nil
}
func DNSControl(owner, action, ticket uint64, reply *Reply) error {
	if err := LoadDNS(); err != nil {
		return err
	}
	valid, _, _ := purego.SyscallN(dnsLibrary.control, uintptr(owner), uintptr(action), uintptr(ticket), uintptr(unsafe.Pointer(reply)))
	runtime.KeepAlive(reply)
	if valid != 1 {
		return &Failure{Kind: "native_abi"}
	}
	return nil
}
func DNSPoll(owner uint64, notice *DNSNotice, host []byte, reply *Reply) error {
	if err := LoadDNS(); err != nil {
		return err
	}
	valid, _, _ := purego.SyscallN(dnsLibrary.poll, uintptr(owner), uintptr(unsafe.Pointer(notice)), uintptr(unsafe.Pointer(unsafe.SliceData(host))), uintptr(len(host)), uintptr(unsafe.Pointer(reply)))
	runtime.KeepAlive(notice)
	runtime.KeepAlive(host)
	runtime.KeepAlive(reply)
	if valid != 1 {
		return &Failure{Kind: "native_abi"}
	}
	return nil
}
func DNSReply(owner, ticket, outcome uint64, answer *DNSAnswer, reply *Reply) error {
	if err := LoadDNS(); err != nil {
		return err
	}
	valid, _, _ := purego.SyscallN(dnsLibrary.reply, uintptr(owner), uintptr(ticket), uintptr(outcome), uintptr(unsafe.Pointer(answer)), uintptr(unsafe.Pointer(reply)))
	runtime.KeepAlive(answer)
	runtime.KeepAlive(reply)
	if valid != 1 {
		return &Failure{Kind: "native_abi"}
	}
	return nil
}
func DNSCauseFor(operation, report uint64, cause *DNSCause, reply *Reply) error {
	if err := LoadDNS(); err != nil {
		return err
	}
	valid, _, _ := purego.SyscallN(dnsLibrary.cause, uintptr(operation), uintptr(report), uintptr(unsafe.Pointer(cause)), uintptr(unsafe.Pointer(reply)))
	runtime.KeepAlive(cause)
	runtime.KeepAlive(reply)
	if valid != 1 {
		return &Failure{Kind: "native_abi"}
	}
	return nil
}
