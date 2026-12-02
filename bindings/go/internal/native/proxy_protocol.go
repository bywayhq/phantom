package native

const (
	RequestOptionsProxyHTTP2 = 8
	EventSourceProxyHTTP2    = 64

	// StateRoute and WebSocketRoute share these bits in their Credentials word.
	RouteHasCredentials = 1
	RouteProxyHTTP2     = 2
)
