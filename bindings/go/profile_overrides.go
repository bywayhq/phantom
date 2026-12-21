package phantom

import "encoding/json"

// ProfileOverrides changes only the specified settings of a browser recipe.
// Nil pointers and slices inherit. Non-nil slices replace lists in order.
type ProfileOverrides struct {
	TLS          TLSOverrides
	HTTP2        HTTP2Overrides
	DisableHTTP3 bool
}

// TLSOverrides controls the TCP TLS profile. Use new(false) to turn off a flag.
type TLSOverrides struct {
	CloseNotify        *bool              `json:"close_notify,omitempty"`
	SessionTicketOrder SessionTicketOrder `json:"session_ticket_order,omitempty"`
	CipherSuites       []string           `json:"cipher_suites,omitzero"`
}

// SessionTicketOrder selects which cached TLS ticket to offer first.
type SessionTicketOrder string

const (
	TicketNewestFirst           SessionTicketOrder = "NewestFirst"
	TicketOldestConnectionFirst SessionTicketOrder = "OldestConnectionFirst"
	TicketOldestFirst           SessionTicketOrder = "OldestFirst"
)

// HTTP2Overrides controls the HTTP/2 connection window and pseudo-header order.
type HTTP2Overrides struct {
	InitialConnectionWindowSize *uint32  `json:"initial_connection_window_size,omitempty"`
	PseudoHeaderOrder           []string `json:"pseudo_header_order,omitzero"`
}

// NewDerivedProfile applies sparse edits to a browser recipe and retains
// its default request template. Use NewCustomProfile for arbitrary fields.
func NewDerivedProfile(selector string, overrides ProfileOverrides) (*Profile, error) {
	if len(selector) > 64*1024 {
		return nil, &Error{Kind: "input_limit"}
	}
	edits := struct {
		TLS   TLSOverrides    `json:"tls,omitzero"`
		HTTP2 HTTP2Overrides  `json:"http2,omitzero"`
		HTTP3 json.RawMessage `json:"http3,omitempty"`
	}{TLS: overrides.TLS, HTTP2: overrides.HTTP2}
	if overrides.DisableHTTP3 {
		edits.HTTP3 = json.RawMessage("null")
	}
	document, err := json.Marshal(edits)
	if err != nil {
		return nil, &Error{Kind: "invalid_profile_declaration"}
	}
	return newProfile(map[string]any{"kind": "derived", "selector": selector}, document)
}
