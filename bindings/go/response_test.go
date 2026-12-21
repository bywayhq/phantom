package phantom

import (
	"reflect"
	"testing"
)

func TestPureResponseHeaderLookupsCopyOrderedBinaryValues(t *testing.T) {
	r := &Response{Headers: []Header{
		{Name: "X-Id", Value: []byte{0xff, 0}},
		{Name: "X-Empty"},
		{Name: "x-ID", Value: []byte("next")},
	}}
	if r.Header("missing") != nil || r.HeaderValues("missing") != nil {
		t.Fatal("absent field returned a value")
	}
	if empty := r.Header("x-empty"); empty == nil || len(empty) != 0 {
		t.Fatal("empty field treated as absent")
	}
	first := r.Header("X-ID")
	all := r.HeaderValues("x-id")
	want := [][]byte{{0xff, 0}, []byte("next")}
	if !reflect.DeepEqual(first, want[0]) || !reflect.DeepEqual(all, want) {
		t.Fatalf("first=%v all=%v", first, all)
	}
	first[0] = 0
	all[1][0] = '!'
	if !reflect.DeepEqual(r.HeaderValues("X-id"), want) {
		t.Fatal("lookup exposed response storage")
	}
}
