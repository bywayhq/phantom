//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"errors"
	"testing"
	"unsafe"
)

func TestCallerDNSCauseVersionRejectsPreviousArity(t *testing.T) {
	_, err := bindDNSSymbols(func(string) (uintptr, error) { return 1, nil }, func(uintptr) (uint64, error) { return 1, nil })
	if failureKind(err) != "native_dns_abi_mismatch" {
		t.Fatalf("three-argument cause ABI passed negotiation: %v", err)
	}
}

func TestCallerDNSCapabilityRequiresEveryTypedEntry(t *testing.T) {
	original := errors.New("missing DNS entry")
	for _, missing := range []string{"phantom_go_caller_dns_version", "phantom_go_caller_dns_clock", "phantom_go_caller_dns_new", "phantom_go_caller_dns_control", "phantom_go_caller_dns_poll", "phantom_go_caller_dns_reply", "phantom_go_caller_dns_cause"} {
		_, err := bindDNSSymbols(func(name string) (uintptr, error) {
			if name == missing {
				return 0, original
			}
			return 1, nil
		}, func(uintptr) (uint64, error) { return 2, nil })
		if failureKind(err) != "native_dns_unavailable" || !errors.Is(err, original) {
			t.Fatalf("missing %s: %v", missing, err)
		}
	}
	if _, err := bindDNSSymbols(func(string) (uintptr, error) { return 1, nil }, func(uintptr) (uint64, error) { return 3, nil }); failureKind(err) != "native_dns_abi_mismatch" {
		t.Fatalf("wrong version accepted: %v", err)
	}
	if unsafe.Sizeof(DNSNotice{}) != 40 || unsafe.Sizeof(DNSAddress{}) != 24 || unsafe.Sizeof(DNSAnswer{}) != 48 || unsafe.Sizeof(DNSCause{}) != 16 {
		t.Fatal("caller DNS ABI layout changed")
	}
}
