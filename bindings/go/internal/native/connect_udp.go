package native

const (
	EventSourceConnectUDPShift = 7
	// StateRoute and WebSocketRoute use bits 2 and 3 of Credentials for CONNECT-UDP.
	RouteConnectUDPShift = 2
	RouteConnectUDPMask  = 3 << RouteConnectUDPShift
)
