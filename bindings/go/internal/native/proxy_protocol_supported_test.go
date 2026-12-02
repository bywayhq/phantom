//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"errors"
	"testing"
)

func TestProxyProtocolCapabilityRequiresVersionOne(t *testing.T) {
	missing := errors.New("missing version symbol")
	for _, cause := range []error{nil, missing} {
		err := checkProxyProtocolVersion(func(name string) (uintptr, error) {
			if name != "phantom_go_proxy_protocol_version" {
				t.Fatalf("unexpected symbol %q", name)
			}
			return 0, cause
		}, func(uintptr) (uint64, error) {
			t.Fatal("called a missing version symbol")
			return 0, nil
		})
		if failureKind(err) != "native_proxy_protocol_unavailable" || cause != nil && !errors.Is(err, cause) {
			t.Fatalf("missing symbol: error = %v, cause = %v", err, cause)
		}
	}
	resolve := func(string) (uintptr, error) { return 17, nil }
	for _, version := range []uint64{0, 2} {
		err := checkProxyProtocolVersion(resolve, func(uintptr) (uint64, error) { return version, nil })
		if failureKind(err) != "native_proxy_protocol_abi_mismatch" {
			t.Fatalf("version %d: error = %v", version, err)
		}
	}
	versionError := errors.New("version call failed")
	if err := checkProxyProtocolVersion(resolve, func(uintptr) (uint64, error) { return 1, versionError }); failureKind(err) != "native_proxy_protocol_abi_mismatch" || !errors.Is(err, versionError) {
		t.Fatalf("version call failure: error = %v", err)
	}
	if err := checkProxyProtocolVersion(resolve, func(entry uintptr) (uint64, error) {
		if entry != 17 {
			t.Fatalf("version address = %d, want 17", entry)
		}
		return 1, nil
	}); err != nil {
		t.Fatal(err)
	}
}
