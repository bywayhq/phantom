package native

const (
	RequestOptionsProxyClientCertificate = 256
	EventSourceProxyClientCertificate    = 8192
	// StateRoute and WebSocketRoute share this bit in their Credentials word.
	RouteProxyClientCertificate = 256
)
