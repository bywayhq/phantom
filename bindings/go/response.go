package phantom

// Response preserves ordered headers. Non-success statuses are ordinary responses.
type Response struct {
	Status   int
	Protocol string
	Headers  []Header
	Body     *Body
	// EffectiveURL is the absolute URL that produced this response.
	EffectiveURL string
	// RedirectsFollowed counts redirects before this response.
	RedirectsFollowed uint64
	// ConnectionSetupRetries counts caller-enabled connection-setup retries
	// across redirect hops, counted when setup starts. It excludes redirects,
	// status retries, reused-connection and GOAWAY replays, proxy authentication,
	// client hints and protocol fallback.
	ConnectionSetupRetries uint64
	// DecodedContentCodings records the applied chain in header order: gzip,
	// deflate, br or zstd.
	DecodedContentCodings []string
	// RedirectHistory is nil unless requested. An enabled zero-hop response has
	// a non-nil history with no entries. No history is returned on request errors.
	RedirectHistory *RedirectHistory
}

// Header returns a copy of the first matching value, ignoring ASCII case.
// An absent field returns nil. An empty field returns a non-nil empty slice.
func (r *Response) Header(name string) []byte {
	for _, field := range r.Headers {
		if sameHeaderName(field.Name, name) {
			return append([]byte{}, field.Value...)
		}
	}
	return nil
}

// HeaderValues returns copies of all matching values in wire order, ignoring
// ASCII case. It returns nil when the field is absent.
func (r *Response) HeaderValues(name string) [][]byte {
	var values [][]byte
	for _, field := range r.Headers {
		if sameHeaderName(field.Name, name) {
			values = append(values, append([]byte{}, field.Value...))
		}
	}
	return values
}
