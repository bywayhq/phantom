package native

// TCPNotice owns no pointers. Kind selects dial, cancellation, read, write,
// write shutdown, close, cause release, or host-drained notification.
type TCPNotice struct {
	Kind, Connection, Ticket, Maximum, Observed, HostLength, Port, Length uint64
}

type TCPCause struct{ Owner, Connection, Ticket, Kind uint64 }
