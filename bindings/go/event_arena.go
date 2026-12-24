package phantom

import "github.com/bywayhq/phantom/bindings/go/internal/native"

type eventArena []byte

func (a eventArena) bytes(span native.Slice) ([]byte, error) {
	if span.Offset > uint64(len(a)) || span.Length > uint64(len(a))-span.Offset {
		return nil, &Error{Kind: "native_abi"}
	}
	return a[span.Offset : span.Offset+span.Length], nil
}

func (a eventArena) text(span native.Slice) (string, error) {
	value, err := a.bytes(span)
	return string(value), err
}

func (a eventArena) copyHeaders(headers []Header, fields []native.OutputField) error {
	total := 0
	for i := range headers {
		field := fields[i]
		name, err := a.text(field.Name)
		if err != nil {
			return err
		}
		value, err := a.bytes(field.Value)
		if err != nil {
			return err
		}
		if field.Sensitive > 1 || len(value) > len(a)-total {
			return &Error{Kind: "native_abi"}
		}
		headers[i] = Header{Name: name, Value: value, Sensitive: field.Sensitive != 0}
		total += len(value)
	}

	// Detach from the reusable event arena in one allocation. Cap each
	// value so appending to it cannot overwrite the following field.
	values := make([]byte, total)
	for i := range headers {
		n := copy(values, headers[i].Value)
		if n == 0 {
			headers[i].Value = nil
			continue
		}
		headers[i].Value = values[:n:n]
		values = values[n:]
	}
	return nil
}
