package phantom

import (
	"testing"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

func TestPackagedNativeABISymbols(t *testing.T) {
	// Identity first resolves dispatch, profile, and session on the loaded library.
	if err := ensureNativeIdentity(); err != nil {
		t.Fatalf("load the paired native ABI: %v", err)
	}

	// The first hot call resolves request, operation, and wait_event. The reserved
	// request flag is rejected before admission.
	var requestReply native.Reply
	if err := nativeSubmit(&native.Request{Flags: 1 << 63}, nil, &requestReply); err != nil {
		t.Fatalf("call the native request wrapper: %v", err)
	}
	if err := nativeRecordError(requestReply.Error); kind(err) != "input_limit" || requestReply.Operation != 0 {
		t.Fatalf("invalid native request: operation = %d, error = %v; want input_limit and no operation", requestReply.Operation, err)
	}

	var operationReply native.Reply
	if err := nativeOperation(0, 0, 0, nil, &operationReply); err != nil {
		t.Fatalf("call the native operation wrapper: %v", err)
	}
	if err := nativeRecordError(operationReply.Error); kind(err) != "invalid_command" || operationReply.Operation != 0 {
		t.Fatalf("invalid native operation: operation = %d, error = %v; want invalid_command and no operation", operationReply.Operation, err)
	}

	// The undersized buffers fail the native capacity check before waiting.
	var event native.Event
	fields, hops := make([]native.OutputField, 1), make([]native.Hop, 1)
	arena, data := make([]byte, 1), make([]byte, 1)
	if err := nativeWaitEvent(&event, fields, hops, arena, data); kind(err) != "native_abi" {
		t.Fatalf("native wait with undersized buffers: got %v; want native_abi", err)
	}
}
