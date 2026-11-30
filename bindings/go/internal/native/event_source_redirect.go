package native

import "unsafe"

// EventSourceRedirectOptions leaves the EventSource ABI 1 opening unchanged.
// All nested spans are borrowed only for the synchronous opening call.
type EventSourceRedirectOptions struct {
	Maximum                                    uint64
	Credentials                                unsafe.Pointer
	CredentialCount, Headers, Phases, Callback uint64
}
