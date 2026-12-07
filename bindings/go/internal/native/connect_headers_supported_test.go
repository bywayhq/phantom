//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"errors"
	"testing"
)

func TestConnectHeadersCapabilityRequiresVersionOne(t *testing.T) {
	missing := errors.New("missing CONNECT headers version")
	err := checkConnectHeadersVersion(func(name string) (uintptr, error) {
		if name != "phantom_go_connect_headers_version" {
			t.Fatalf("unexpected symbol %q", name)
		}
		return 0, missing
	}, func(uintptr) (uint64, error) {
		t.Fatal("called a missing version symbol")
		return 0, nil
	})
	if failureKind(err) != "native_connect_headers_unavailable" || !errors.Is(err, missing) {
		t.Fatalf("missing symbol: error = %v", err)
	}
	resolve := func(string) (uintptr, error) { return 13, nil }
	err = checkConnectHeadersVersion(resolve, func(uintptr) (uint64, error) { return 2, nil })
	if failureKind(err) != "native_connect_headers_abi_mismatch" {
		t.Fatalf("wrong version: error = %v", err)
	}
	err = checkConnectHeadersVersion(resolve, func(address uintptr) (uint64, error) {
		if address != 13 {
			t.Fatalf("version address = %d, want 13", address)
		}
		return 1, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
