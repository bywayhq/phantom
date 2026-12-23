package phantom

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

type tcpCauseKey struct{ connection, ticket, kind uint64 }
type tcpContextKey struct{}
type tcpDialKey struct{}
type tcpDialLease struct {
	owner  uint64
	active atomic.Bool
}

// tcpConnector belongs to one client's pools. Fork creates another owner around
// the same opener, so shutting down one client never closes its sibling's streams.
type tcpConnector struct {
	id               uint64
	dial             func(context.Context, string, string) (net.Conn, error)
	maximum          uint32
	stop             sync.Once
	closed           atomic.Bool
	mu               sync.Mutex
	active           map[uint64]context.CancelFunc
	connections      map[uint64]*tcpConnection
	causes           map[tcpCauseKey]error
	cleanup, failure error
	channel          chan completion
	settled          chan struct{}
}

func newTCPConnector(dial func(context.Context, string, string) (net.Conn, error), maximum uint32) (*tcpConnector, error) {
	if maximum == 0 {
		maximum = 8
	}
	if err := ensureNativeIdentity(); err != nil {
		return nil, err
	}
	if err := native.LoadTCP(); err != nil {
		return nil, nativeBoundaryError(err)
	}
	pump.once.Do(func() { pump.pending = make(map[uint64]pendingOperation); go completionPump() })
	pump.mu.Lock()
	defer pump.mu.Unlock()
	if pump.failure != nil {
		return nil, pump.failure
	}
	var reply native.Reply
	if err := native.TCPNew(uint64(maximum), &reply); err != nil {
		return nil, nativeBoundaryError(err)
	}
	if err := nativeRecordError(reply.Error); err != nil {
		return nil, err
	}
	if reply.Operation == 0 {
		return nil, &Error{Kind: "native_abi"}
	}
	owner := &tcpConnector{id: reply.Operation, dial: dial, maximum: maximum, active: make(map[uint64]context.CancelFunc), connections: make(map[uint64]*tcpConnection), causes: make(map[tcpCauseKey]error), channel: make(chan completion, 2), settled: make(chan struct{})}
	pump.pending[owner.id] = pendingOperation{channel: owner.channel}
	go owner.run()
	return owner, nil
}

func (c *Client) networkContext(ctx context.Context) context.Context {
	ctx = c.dnsContext(ctx)
	if c != nil && c.tcpConnector != nil && ctx != nil {
		ctx = context.WithValue(ctx, tcpContextKey{}, c.tcpConnector)
	}
	return ctx
}

func (r *tcpConnector) retain(err error) {
	if err != nil && r.cleanup == nil {
		r.cleanup = err
	}
}
func (r *tcpConnector) wakeAfterFailure() {
	r.mu.Lock()
	failed := r.failure != nil
	r.mu.Unlock()
	if !failed {
		return
	}
	select {
	case r.channel <- completion{kind: 10}:
	default:
	}
}
func (r *tcpConnector) control(action, ticket uint64) (uint64, error) {
	var reply native.Reply
	if err := native.TCPControl(r.id, action, ticket, &reply); err != nil {
		return 0, nativeBoundaryError(err)
	}
	return reply.Operation, nativeRecordError(reply.Error)
}
func (r *tcpConnector) beginClose() {
	r.stop.Do(func() {
		r.closed.Store(true)
		if _, err := r.control(1, 0); err != nil {
			r.fail(err)
		}
	})
}
func (r *tcpConnector) close(ctx context.Context) error {
	if ctx == nil {
		return &Error{Kind: "invalid_context"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if lease, ok := ctx.Value(tcpDialKey{}).(*tcpDialLease); ok && lease.owner == r.id && lease.active.Load() {
		return &Error{Kind: "tcp_close_from_callback"}
	}
	r.beginClose()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-r.settled:
	}
	r.mu.Lock()
	err := errors.Join(r.failure, r.cleanup)
	r.cleanup = nil
	r.mu.Unlock()
	if err != nil {
		return &Error{Kind: "tcp_cleanup", cause: err}
	}
	return nil
}
func (r *tcpConnector) fail(err error) {
	r.closed.Store(true)
	r.mu.Lock()
	if r.failure != nil {
		r.mu.Unlock()
		return
	}
	r.failure = err
	for _, cancel := range r.active {
		cancel()
	}
	connections := make([]*tcpConnection, 0, len(r.connections))
	for _, connection := range r.connections {
		connections = append(connections, connection)
	}
	r.mu.Unlock()
	for _, connection := range connections {
		connection.close()
	}
	// Pump failure must not abandon callbacks or live net.Conn methods. Native
	// abort releases only cause-only custody; host work still reports real exit.
	if _, failure := r.control(3, 0); failure != nil {
		r.mu.Lock()
		r.retain(failure)
		r.mu.Unlock()
	}
	r.wakeAfterFailure()
}

func (r *tcpConnector) run() {
	defer close(r.settled)
	var host, data [maxChunk]byte
	for event := range r.channel {
		if event.Error != nil {
			r.fail(event.Error)
		}
		if event.kind != 10 && event.Error == nil {
			return
		}
		if err := r.poll(host[:], data[:]); err != nil {
			r.fail(err)
		}
		r.mu.Lock()
		broken := r.failure != nil && len(r.active) == 0 && len(r.connections) == 0
		if broken {
			for _, cause := range r.causes {
				r.retain(cause)
			}
			clear(r.causes)
		}
		r.mu.Unlock()
		if broken {
			return
		}
	}
}
func (r *tcpConnector) poll(host, data []byte) error {
	for {
		var notice native.TCPNotice
		var reply native.Reply
		if err := native.TCPPoll(r.id, &notice, host, data, &reply); err != nil {
			return nativeBoundaryError(err)
		}
		if err := nativeRecordError(reply.Error); err != nil {
			return err
		}
		if notice.Kind == 0 {
			return nil
		}
		if notice.HostLength > maxChunk || notice.Length > maxChunk || notice.Maximum > maxChunk || notice.Observed > 1 || notice.Port > 65535 {
			return &Error{Kind: "native_abi"}
		}
		switch notice.Kind {
		case 1:
			if notice.Ticket == 0 || notice.Connection != notice.Ticket || notice.HostLength == 0 || !utf8.Valid(host[:notice.HostLength]) {
				return &Error{Kind: "native_abi"}
			}
			lease := &tcpDialLease{owner: r.id}
			lease.active.Store(true)
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), tcpDialKey{}, lease))
			r.mu.Lock()
			if _, exists := r.active[notice.Ticket]; exists {
				r.mu.Unlock()
				cancel()
				return &Error{Kind: "native_abi"}
			}
			r.active[notice.Ticket] = cancel
			unavailable := r.closed.Load() || r.failure != nil
			r.mu.Unlock()
			if unavailable {
				cancel()
			}
			go r.invoke(ctx, cancel, lease, notice.Ticket, net.JoinHostPort(string(host[:notice.HostLength]), strconv.FormatUint(notice.Port, 10)))
		case 2:
			r.mu.Lock()
			cancel := r.active[notice.Ticket]
			r.mu.Unlock()
			if cancel != nil {
				cancel()
			}
		case 3, 4, 5, 6:
			r.mu.Lock()
			connection := r.connections[notice.Connection]
			r.mu.Unlock()
			if connection == nil {
				return &Error{Kind: "native_abi"}
			}
			if notice.Kind == 6 {
				connection.close()
				continue
			}
			if notice.Ticket == 0 || (notice.Kind == 3 && (notice.Maximum == 0 || notice.Length != 0)) || (notice.Kind == 4 && notice.Length == 0) {
				return &Error{Kind: "native_abi"}
			}
			operation := tcpIO{ticket: notice.Ticket, kind: notice.Kind, maximum: int(notice.Maximum)}
			if notice.Kind == 4 {
				operation.bytes = append([]byte(nil), data[:notice.Length]...)
			}
			if err := connection.submit(operation); err != nil {
				return err
			}
		case 7:
			key := tcpCauseKey{notice.Connection, notice.Ticket, notice.Maximum}
			r.mu.Lock()
			if cause := r.causes[key]; cause != nil {
				if notice.Observed == 0 {
					r.retain(cause)
				}
				delete(r.causes, key)
			}
			r.mu.Unlock()
		case 8:
			r.mu.Lock()
			r.dial = nil
			r.mu.Unlock()
		default:
			return &Error{Kind: "native_abi"}
		}
	}
}

func validTCPConnection(connection net.Conn) error {
	if connection == nil {
		return &Error{Kind: "invalid_tcp_connection"}
	}
	if isNilTCPConnection(connection) {
		return &Error{Kind: "invalid_tcp_connection"}
	}
	if _, encrypted := connection.(*tls.Conn); encrypted {
		return &Error{Kind: "tcp_requires_plaintext"}
	}
	return nil
}
func (r *tcpConnector) invoke(ctx context.Context, cancel context.CancelFunc, lease *tcpDialLease, ticket uint64, address string) {
	var connection net.Conn
	var failure error
	called := false
	defer func() {
		if value := recover(); value != nil {
			cause, _ := value.(error)
			failure = &Error{Kind: "tcp_callback_panic", cause: cause}
		}
		lease.active.Store(false)
		if called && failure == nil && connection != nil {
			failure = validTCPConnection(connection)
		}
		if called && failure == nil && connection == nil && ctx.Err() == nil {
			failure = &Error{Kind: "invalid_tcp_connection"}
		}
		if !called || failure != nil || ctx.Err() != nil {
			if connection != nil && !isNilTCPConnection(connection) {
				failure = errors.Join(failure, tcpClose(connection))
			}
			r.replyDial(ticket, 0, failure)
		} else {
			owner := newTCPConnection(r, ticket, connection)
			r.mu.Lock()
			r.connections[ticket] = owner
			r.mu.Unlock()
			accepted, err := r.reply(ticket, ticket, 1, 1, 0, nil, nil)
			owner.registered.Store(accepted)
			close(owner.transferred)
			if err != nil || !accepted {
				owner.close()
				<-owner.settled
				r.replyDial(ticket, 0, err)
			}
		}
		cancel()
		r.mu.Lock()
		delete(r.active, ticket)
		r.mu.Unlock()
		r.wakeAfterFailure()
	}()
	active, err := r.control(2, ticket)
	if err != nil {
		failure = err
		return
	}
	if active == 0 || ctx.Err() != nil {
		return
	}
	r.mu.Lock()
	dial := r.dial
	r.mu.Unlock()
	if dial == nil {
		return
	}
	called = true
	connection, failure = dial(ctx, "tcp", address)
}
func isNilTCPConnection(connection net.Conn) bool {
	value := reflect.ValueOf(connection)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

func (r *tcpConnector) replyDial(ticket, outcome uint64, failure error) {
	if failure != nil {
		outcome = 2
	}
	_, err := r.reply(ticket, ticket, 1, outcome, 0, nil, failure)
	if err != nil {
		r.fail(err)
	}
}
func (r *tcpConnector) reply(connection, ticket, kind, outcome uint64, count int, data []byte, failure error) (bool, error) {
	key := tcpCauseKey{connection, ticket, kind}
	if failure != nil {
		r.mu.Lock()
		r.causes[key] = failure
		r.mu.Unlock()
	}
	var reply native.Reply
	err := nativeBoundaryError(native.TCPReply(r.id, connection, ticket, kind, outcome, uint64(count), data, &reply))
	if err == nil {
		err = nativeRecordError(reply.Error)
	}
	if err != nil || reply.Operation == 0 {
		r.mu.Lock()
		if cause := r.causes[key]; cause != nil {
			r.retain(cause)
			delete(r.causes, key)
		}
		r.mu.Unlock()
	}
	return reply.Operation != 0, err
}

func networkError(ctx context.Context, operation uint64, err error, report bool) error {
	err = dnsError(ctx, operation, err, report)
	if err == nil || ctx == nil || operation == 0 {
		return err
	}
	owner, _ := ctx.Value(tcpContextKey{}).(*tcpConnector)
	if owner == nil {
		return err
	}
	var cause native.TCPCause
	var reply native.Reply
	var observed uint64
	if report {
		observed = 1
	}
	if failure := native.TCPCauseFor(operation, observed, &cause, &reply); failure != nil {
		return errors.Join(err, nativeBoundaryError(failure))
	}
	if failure := nativeRecordError(reply.Error); failure != nil {
		return errors.Join(err, failure)
	}
	if cause.Owner == 0 {
		return err
	}
	if cause.Owner != owner.id {
		return errors.Join(err, &Error{Kind: "native_abi"})
	}
	owner.mu.Lock()
	original := owner.causes[tcpCauseKey{cause.Connection, cause.Ticket, cause.Kind}]
	owner.mu.Unlock()
	if original == nil {
		return errors.Join(err, &Error{Kind: "native_abi"})
	}
	if errors.Is(err, original) {
		return err
	}
	if typed, ok := err.(*Error); ok {
		copy := *typed
		copy.cause = errors.Join(typed.cause, original)
		return &copy
	}
	return errors.Join(err, &Error{Kind: "tcp_callback", cause: original})
}
