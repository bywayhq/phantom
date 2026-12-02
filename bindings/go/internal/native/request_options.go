package native

const (
	RequestProtocolH1         = 1
	RequestProtocolH2         = 2
	RequestProtocolH3         = 3
	RequestProtocolNegotiated = 4

	RequestRouteDirect = 1
	RequestRouteProxy  = 2

	RequestOptionsCredentials = 1
	RequestOptionsSSE         = 2
	RequestOptionsRedirect    = 4
)

// RequestOptions mirrors the optional ABI 1 descriptor. Its spans are borrowed
// for the synchronous submission call.
type RequestOptions struct {
	Protocol    uint64
	Route       uint64
	Flags       uint64
	HeaderHooks uint64
	HookPhases  uint64
	SSELine     uint64
	SSEEvent    uint64
	Proxy       Span
	Username    Span
	Password    Span
}
