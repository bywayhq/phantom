package phantom

import (
	"context"
	"encoding/json"
	"sync"
)

const maxMetadata = 256 * 1024
const maxChunk = 64 * 1024
const maxUpload = 8 * 1024 * 1024

type reply struct {
	Value json.RawMessage `json:"value"`
	Error *Error          `json:"error"`
}

var scratch = sync.Pool{New: func() any { return make([]byte, maxMetadata) }}

func dispatch(command any, data []byte) (json.RawMessage, error) {
	input, err := json.Marshal(command)
	if err != nil || len(input) > 64*1024 || len(data) > maxUpload {
		return nil, &Error{Kind: "input_limit"}
	}
	if err := ensureNativeIdentity(); err != nil {
		return nil, err
	}
	output := scratch.Get().([]byte)
	defer scratch.Put(output)
	length, err := nativeDispatch(input, data, output)
	if err != nil {
		return nil, err
	}
	if length <= 0 || length > len(output) {
		return nil, &Error{Kind: "native_abi"}
	}
	var response reply
	if json.Unmarshal(output[:length], &response) != nil {
		return nil, &Error{Kind: "native_abi"}
	}
	if response.Error != nil {
		return nil, response.Error
	}
	return response.Value, nil
}

func control(kind string, idName string, id uint64) error {
	var code uint64
	switch kind {
	case "cancel":
		code = 5
	case "ack":
		code = 6
	case "close_body":
		code = 7
	case "close_upload":
		code = 8
	}
	if code != 0 {
		_, err := submitOperation(code, id, 0, nil)
		return err
	}
	_, err := dispatch(map[string]any{"kind": kind, idName: id}, nil)
	return err
}

func perform(ctx context.Context, command any, data []byte, accept func(completion) error) error {
	return performStarted(ctx, command, data, nil, accept)
}

// started runs outside the pump lock, after native admission and registration.
func performStarted(ctx context.Context, command any, data []byte, started func(), accept func(completion) error) error {
	return performSubmitted(ctx, func() (uint64, error) {
		value, err := dispatch(command, data)
		if err != nil {
			return 0, err
		}
		var submitted struct {
			Operation uint64 `json:"operation"`
		}
		if json.Unmarshal(value, &submitted) != nil || submitted.Operation == 0 {
			return 0, &Error{Kind: "native_abi"}
		}
		return submitted.Operation, nil
	}, started, accept)
}
