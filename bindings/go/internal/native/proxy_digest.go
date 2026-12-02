package native

const (
	RequestOptionsProxyDigest = 16
	RequestOptionsDigestMD5   = 32
	EventSourceProxyDigest    = 512
	EventSourceDigestMD5      = 1024

	// StateRoute and WebSocketRoute share these bits in their Credentials word.
	RouteProxyDigest = 16
	RouteDigestMD5   = 32
)
