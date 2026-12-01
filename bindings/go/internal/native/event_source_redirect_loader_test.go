//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"errors"
	"testing"
	"unsafe"
)

func TestEventSourceRedirectCapabilityRejectsOlderPayloadBeforeAdmission(t *testing.T) {
	cause := errors.New("missing redirect opening export")
	for _, missing := range []string{"phantom_go_event_source_redirect_version", "phantom_go_event_source_redirect_open"} {
		_, err := bindEventSourceRedirectSymbols(func(name string) (uintptr, error) {
			if name == missing {
				return 0, cause
			}
			return 1, nil
		}, func(uintptr) (uint64, error) { return 1, nil })
		if failureKind(err) != "native_event_source_redirect_unavailable" || !errors.Is(err, cause) {
			t.Fatalf("missing %s: %v", missing, err)
		}
	}
	for _, version := range []uint64{0, 2} {
		_, err := bindEventSourceRedirectSymbols(func(string) (uintptr, error) { return 1, nil }, func(uintptr) (uint64, error) { return version, nil })
		if failureKind(err) != "native_event_source_redirect_abi_mismatch" {
			t.Fatalf("version %d: %v", version, err)
		}
	}
	if unsafe.Sizeof(EventSourceRedirectOptions{}) != 48 || unsafe.Sizeof(EventSourceOpening{}) != 240 {
		t.Fatal("source redirect layout changed an existing ABI")
	}
}
