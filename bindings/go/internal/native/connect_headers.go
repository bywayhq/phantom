package native

const (
	RequestOptionsConnectHeaders = 64
	EventSourceConnectHeaders    = 2048
	// StateRoute and WebSocketRoute share this bit in their Credentials word.
	RouteConnectHeaders = 64
)
