//go:build (windows && amd64) || ((linux || darwin) && (amd64 || arm64))

package native

import (
	"errors"
	"reflect"
	"testing"
)

func TestRequestOptionsCapabilityRequiresBothSymbolsAndABIVersion(t *testing.T) {
	const versionSymbol = "phantom_go_request_options_version"
	const submitSymbol = "phantom_go_request_with_options"
	missingError := errors.New("missing request options symbol")
	for _, missing := range []string{versionSymbol, submitSymbol} {
		t.Run(missing, func(t *testing.T) {
			for _, cause := range []error{nil, missingError} {
				address, err := bindRequestOptionsSymbols(func(name string) (uintptr, error) {
					if name == missing {
						return 0, cause
					}
					return 1, nil
				}, func(uintptr) (uint64, error) {
					t.Fatal("called version before resolving both symbols")
					return 0, nil
				})
				if address != 0 || failureKind(err) != "native_request_options_unavailable" || cause != nil && !errors.Is(err, cause) {
					t.Fatalf("address = %d, error = %v, cause = %v", address, err, cause)
				}
			}
		})
	}
	resolve := func(name string) (uintptr, error) {
		if name == versionSymbol {
			return 13, nil
		}
		if name == submitSymbol {
			return 17, nil
		}
		t.Fatalf("unexpected symbol %q", name)
		return 0, nil
	}
	versionError := errors.New("request options version call failed")
	address, err := bindRequestOptionsSymbols(resolve, func(uintptr) (uint64, error) { return 1, versionError })
	if address != 0 || failureKind(err) != "native_request_options_abi_mismatch" || !errors.Is(err, versionError) {
		t.Fatalf("version failure: address = %d, error = %v", address, err)
	}
	address, err = bindRequestOptionsSymbols(resolve, func(uintptr) (uint64, error) { return 2, nil })
	if address != 0 || failureKind(err) != "native_request_options_abi_mismatch" {
		t.Fatalf("wrong version: address = %d, error = %v", address, err)
	}
	address, err = bindRequestOptionsSymbols(resolve, func(entry uintptr) (uint64, error) {
		if entry != 13 {
			t.Fatalf("version address = %d, want 13", entry)
		}
		return 1, nil
	})
	if address != 17 || err != nil {
		t.Fatalf("version 1: address = %d, error = %v", address, err)
	}
}

func TestRequestOptionsLayoutMatchesCABI(t *testing.T) {
	record := reflect.TypeFor[RequestOptions]()
	if size, alignment := record.Size(), record.Align(); size != 104 || alignment != 8 {
		t.Errorf("size = %d, alignment = %d, want size 104 and alignment 8", size, alignment)
	}
	fields := []struct {
		name   string
		offset uintptr
	}{
		{"Protocol", 0},
		{"Route", 8},
		{"Flags", 16},
		{"HeaderHooks", 24},
		{"HookPhases", 32},
		{"SSELine", 40},
		{"SSEEvent", 48},
		{"Proxy", 56},
		{"Username", 72},
		{"Password", 88},
	}
	if record.NumField() != len(fields) {
		t.Errorf("field count = %d, want %d", record.NumField(), len(fields))
	}
	for _, want := range fields {
		field, ok := record.FieldByName(want.name)
		if !ok {
			t.Errorf("missing field %s", want.name)
			continue
		}
		if field.Offset != want.offset {
			t.Errorf("%s offset = %d, want %d", want.name, field.Offset, want.offset)
		}
	}
}
