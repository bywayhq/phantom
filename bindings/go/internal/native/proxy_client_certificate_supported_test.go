//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"errors"
	"testing"
)

func TestProxyClientCertificateCapabilityRequiresVersionOne(t *testing.T) {
	missing := errors.New("missing proxy client certificate version")
	err := checkProxyClientCertificateVersion(func(name string) (uintptr, error) {
		if name != "phantom_go_proxy_client_certificate_version" {
			t.Fatalf("unexpected symbol %q", name)
		}
		return 0, missing
	}, func(uintptr) (uint64, error) {
		t.Fatal("called a missing version symbol")
		return 0, nil
	})
	if failureKind(err) != "native_proxy_client_certificate_unavailable" || !errors.Is(err, missing) {
		t.Fatalf("missing symbol: error = %v", err)
	}
	resolve := func(string) (uintptr, error) { return 13, nil }
	err = checkProxyClientCertificateVersion(resolve, func(uintptr) (uint64, error) { return 2, nil })
	if failureKind(err) != "native_proxy_client_certificate_abi_mismatch" {
		t.Fatalf("wrong version: error = %v", err)
	}
	err = checkProxyClientCertificateVersion(resolve, func(address uintptr) (uint64, error) {
		if address != 13 {
			t.Fatalf("version address = %d, want 13", address)
		}
		return 1, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
