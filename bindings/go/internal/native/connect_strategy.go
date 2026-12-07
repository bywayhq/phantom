package native

const (
	RequestOptionsSpeculativeTLS = 128
	EventSourceSpeculativeTLS    = 4096
	// StateRoute and WebSocketRoute share this bit in their Credentials word.
	RouteSpeculativeTLS = 128
)
