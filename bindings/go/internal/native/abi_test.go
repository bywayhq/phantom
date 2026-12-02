package native

import (
	"reflect"
	"testing"
)

func TestNativeLayoutMatchesThe64BitCABI(t *testing.T) {
	if reflect.TypeFor[uintptr]().Size() != 8 {
		t.Skip("typed ABI is limited to 64-bit hosts")
	}
	type fieldLayout struct {
		name   string
		offset uintptr
	}
	// Pin the offsets from the repr(C) records in native/src/ffi/hot.rs.
	for _, test := range []struct {
		record    reflect.Type
		size      uintptr
		alignment int
		fields    []fieldLayout
	}{
		{reflect.TypeFor[Span](), 16, 8, []fieldLayout{
			{"Pointer", 0},
			{"Length", 8},
		}},
		{reflect.TypeFor[Field](), 40, 8, []fieldLayout{
			{"Name", 0},
			{"Value", 16},
			{"Sensitive", 32},
		}},
		{reflect.TypeFor[Timeout](), 16, 8, []fieldLayout{
			{"Mode", 0},
			{"Nanoseconds", 8},
		}},
		{reflect.TypeFor[Retry](), 96, 8, []fieldLayout{
			{"Flags", 0},
			{"ConnectionMaximum", 8},
			{"ConnectionDelay", 16},
			{"ConnectionMaximumDelay", 24},
			{"Statuses", 32},
			{"StatusCount", 40},
			{"StatusMaximum", 48},
			{"StatusDelay", 56},
			{"StatusMaximumDelay", 64},
			{"RetryAfter", 72},
			{"Unprocessed", 80},
			{"Maximum", 88},
		}},
		{reflect.TypeFor[Request](), 256, 8, []fieldLayout{
			{"Client", 0},
			{"Method", 8},
			{"URL", 24},
			{"Headers", 40},
			{"HeaderCount", 48},
			{"Trailers", 56},
			{"TrailerCount", 64},
			{"Flags", 72},
			{"ExpectContinue", 80},
			{"Budget", 88},
			{"Transfer", 96},
			{"Diagnostics", 104},
			{"PreparedBody", 112},
			{"Upload", 120},
			{"Timeouts", 128},
			{"DecodedMaximum", 208},
			{"RedirectMaximum", 216},
			{"CredentialHeaders", 224},
			{"CredentialHeaderCount", 232},
			{"RedirectHistory", 240},
			{"Retry", 248},
		}},
		{reflect.TypeFor[ErrorRecord](), 192, 1, []fieldLayout{
			{"Kind", 0},
			{"Protocol", 64},
			{"TimeoutPhase", 128},
		}},
		{reflect.TypeFor[Reply](), 200, 8, []fieldLayout{
			{"Operation", 0},
			{"Error", 8},
		}},
		{reflect.TypeFor[Slice](), 16, 8, []fieldLayout{
			{"Offset", 0},
			{"Length", 8},
		}},
		{reflect.TypeFor[OutputField](), 40, 8, []fieldLayout{
			{"Name", 0},
			{"Value", 16},
			{"Sensitive", 32},
		}},
		{reflect.TypeFor[Hop](), 72, 8, []fieldLayout{
			{"From", 0},
			{"To", 16},
			{"Method", 32},
			{"NextMethod", 48},
			{"Status", 64},
		}},
		{reflect.TypeFor[Event](), 336, 8, []fieldLayout{
			{"Operation", 0},
			{"Kind", 8},
			{"Body", 16},
			{"Status", 24},
			{"Protocol", 32},
			{"Redirects", 40},
			{"SetupRetries", 48},
			{"HistoryPresent", 56},
			{"HistoryOmitted", 64},
			{"Part", 72},
			{"TrailerState", 80},
			{"FieldCount", 88},
			{"HopCount", 96},
			{"CodingCount", 104},
			{"ArenaLength", 112},
			{"DataLength", 120},
			{"EffectiveURL", 128},
			{"Error", 144},
		}},
	} {
		t.Run(test.record.Name(), func(t *testing.T) {
			if got := test.record.Size(); got != test.size {
				t.Errorf("size = %d, want %d", got, test.size)
			}
			if got := test.record.Align(); got != test.alignment {
				t.Errorf("alignment = %d, want %d", got, test.alignment)
			}
			if got := test.record.NumField(); got != len(test.fields) {
				t.Errorf("field count = %d, want %d", got, len(test.fields))
			}
			for _, want := range test.fields {
				field, ok := test.record.FieldByName(want.name)
				if !ok {
					t.Errorf("missing field %s", want.name)
					continue
				}
				if field.Offset != want.offset {
					t.Errorf("%s offset = %d, want %d", want.name, field.Offset, want.offset)
				}
			}
		})
	}
	for _, test := range []struct {
		record reflect.Type
		size   uintptr
	}{
		{reflect.TypeFor[EventSourceOpening](), 240},
		{reflect.TypeFor[EventSourceHeader](), 48},
		{reflect.TypeFor[EventSourceResult](), 448},
	} {
		if got := test.record.Size(); got != test.size {
			t.Errorf("%s size = %d, want %d", test.record.Name(), got, test.size)
		}
	}
}
