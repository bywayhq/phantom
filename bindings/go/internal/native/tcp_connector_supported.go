//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

type tcpBindings struct{ create, control, poll, reply, cause uintptr }

var tcpLibrary struct {
	once sync.Once
	tcpBindings
	err error
}

func bindTCPSymbols(resolve func(string) (uintptr, error), version func(uintptr) (uint64, error)) (tcpBindings, error) {
	var result tcpBindings
	var entry uintptr
	for _, symbol := range []struct {
		name    string
		address *uintptr
	}{
		{"phantom_go_tcp_version", &entry}, {"phantom_go_tcp_new", &result.create},
		{"phantom_go_tcp_control", &result.control}, {"phantom_go_tcp_poll", &result.poll},
		{"phantom_go_tcp_reply", &result.reply}, {"phantom_go_tcp_cause", &result.cause},
	} {
		address, err := resolve(symbol.name)
		if err != nil || address == 0 {
			return tcpBindings{}, &Failure{Kind: "native_tcp_unavailable", Cause: err}
		}
		*symbol.address = address
	}
	value, err := version(entry)
	if err != nil || value != 1 {
		return tcpBindings{}, &Failure{Kind: "native_tcp_abi_mismatch", Cause: err}
	}
	return result, nil
}

func LoadTCP() error {
	if err := loadHot(); err != nil {
		return err
	}
	tcpLibrary.once.Do(func() {
		tcpLibrary.tcpBindings, tcpLibrary.err = bindTCPSymbols(func(name string) (uintptr, error) { return nativeSymbol(library.handle, name) }, func(address uintptr) (uint64, error) {
			value, _, _ := purego.SyscallN(address)
			return uint64(value), nil
		})
	})
	return tcpLibrary.err
}
func TCPNew(maximum uint64, reply *Reply) error {
	if err := LoadTCP(); err != nil {
		return err
	}
	valid, _, _ := purego.SyscallN(tcpLibrary.create, uintptr(maximum), uintptr(unsafe.Pointer(reply)))
	runtime.KeepAlive(reply)
	if valid != 1 {
		return &Failure{Kind: "native_abi"}
	}
	return nil
}
func TCPControl(owner, action, ticket uint64, reply *Reply) error {
	if err := LoadTCP(); err != nil {
		return err
	}
	valid, _, _ := purego.SyscallN(tcpLibrary.control, uintptr(owner), uintptr(action), uintptr(ticket), uintptr(unsafe.Pointer(reply)))
	runtime.KeepAlive(reply)
	if valid != 1 {
		return &Failure{Kind: "native_abi"}
	}
	return nil
}
func TCPPoll(owner uint64, notice *TCPNotice, host, data []byte, reply *Reply) error {
	if err := LoadTCP(); err != nil {
		return err
	}
	valid, _, _ := purego.SyscallN(tcpLibrary.poll, uintptr(owner), uintptr(unsafe.Pointer(notice)), uintptr(unsafe.Pointer(unsafe.SliceData(host))), uintptr(len(host)), uintptr(unsafe.Pointer(unsafe.SliceData(data))), uintptr(len(data)), uintptr(unsafe.Pointer(reply)))
	runtime.KeepAlive(notice)
	runtime.KeepAlive(host)
	runtime.KeepAlive(data)
	runtime.KeepAlive(reply)
	if valid != 1 {
		return &Failure{Kind: "native_abi"}
	}
	return nil
}
func TCPReply(owner, connection, ticket, kind, outcome, count uint64, data []byte, reply *Reply) error {
	if err := LoadTCP(); err != nil {
		return err
	}
	valid, _, _ := purego.SyscallN(tcpLibrary.reply, uintptr(owner), uintptr(connection), uintptr(ticket), uintptr(kind), uintptr(outcome), uintptr(count), uintptr(unsafe.Pointer(unsafe.SliceData(data))), uintptr(len(data)), uintptr(unsafe.Pointer(reply)))
	runtime.KeepAlive(data)
	runtime.KeepAlive(reply)
	if valid != 1 {
		return &Failure{Kind: "native_abi"}
	}
	return nil
}
func TCPCauseFor(operation, report uint64, cause *TCPCause, reply *Reply) error {
	if err := LoadTCP(); err != nil {
		return err
	}
	valid, _, _ := purego.SyscallN(tcpLibrary.cause, uintptr(operation), uintptr(report), uintptr(unsafe.Pointer(cause)), uintptr(unsafe.Pointer(reply)))
	runtime.KeepAlive(cause)
	runtime.KeepAlive(reply)
	if valid != 1 {
		return &Failure{Kind: "native_abi"}
	}
	return nil
}
