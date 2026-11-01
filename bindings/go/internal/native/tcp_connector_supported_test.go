//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"errors"
	"testing"
	"unsafe"
)

func TestTCPNegotiationRequiresEverySymbolAndExactVersion(t *testing.T) {
	symbols := []string{"phantom_go_tcp_version", "phantom_go_tcp_new", "phantom_go_tcp_control", "phantom_go_tcp_poll", "phantom_go_tcp_reply", "phantom_go_tcp_cause"}
	for _, missing := range symbols {
		_, err := bindTCPSymbols(func(name string) (uintptr, error) {
			if name == missing {
				return 0, errors.New("missing")
			}
			return 1, nil
		}, func(uintptr) (uint64, error) { return 1, nil })
		if err == nil {
			t.Fatalf("missing %s admitted", missing)
		}
	}
	for _, version := range []uint64{0, 2} {
		_, err := bindTCPSymbols(func(string) (uintptr, error) { return 1, nil }, func(uintptr) (uint64, error) { return version, nil })
		if err == nil {
			t.Fatal("wrong TCP capability version admitted")
		}
	}
	if _, err := bindTCPSymbols(func(string) (uintptr, error) { return 1, nil }, func(uintptr) (uint64, error) { return 1, nil }); err != nil {
		t.Fatal(err)
	}
}
func TestTCPDescriptorsMatchFixedWidthABI(t *testing.T) {
	if unsafe.Sizeof(TCPNotice{}) != 64 || unsafe.Sizeof(TCPCause{}) != 32 {
		t.Fatal("TCP descriptor layout changed")
	}
}
