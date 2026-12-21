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

func (a eventArena) header(field native.OutputField) (Header, error) {
	name, err := a.text(field.Name)
	if err != nil {
		return Header{}, err
	}
	value, err := a.bytes(field.Value)
	if err != nil {
		return Header{}, err
	}
	if field.Sensitive > 1 {
		return Header{}, &Error{Kind: "native_abi"}
	}
	return Header{Name: name, Value: append([]byte(nil), value...), Sensitive: field.Sensitive != 0}, nil
}
