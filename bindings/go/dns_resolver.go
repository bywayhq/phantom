package phantom

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

// DNSLookup answers one complete hostname lookup. Preserve the order you want
// Phantom to race; duplicates are retained. There is no system-resolver fallback.
// Honor ctx cancellation; the shared admission slot lasts until actual return.
type DNSLookup func(context.Context, string) (DNSAnswer, error)

// DNSResolverOptions bounds callback work across every client using a resolver.
// Zero fields select a two-second lookup timeout and eight concurrent callbacks.
type DNSResolverOptions struct {
	LookupTimeout time.Duration
	MaxConcurrent uint32
}

// DNSNegativeKind distinguishes a missing name from a name without usable records.
type DNSNegativeKind uint8

const (
	DNSNXDomain DNSNegativeKind = 2
	DNSNoData   DNSNegativeKind = 3
)

// DNSAnswer is immutable. Its TTL starts at construction, including validation;
// reusing it never refreshes its lifetime. The zero value is invalid.
// Constructors require the optional caller-DNS native capability.
type DNSAnswer struct {
	kind      uint64
	stamp     uint64
	ttl       time.Duration
	hasTTL    bool
	addresses []native.DNSAddress
}

func (DNSAnswer) String() string     { return "phantom.DNSAnswer{[redacted]}" }
func (a DNSAnswer) GoString() string { return a.String() }

func dnsStamp() (uint64, error) {
	if err := ensureNativeIdentity(); err != nil {
		return 0, err
	}
	var reply native.Reply
	if err := native.DNSClock(&reply); err != nil {
		return 0, nativeBoundaryError(err)
	}
	return reply.Operation, nativeRecordError(reply.Error)
}

// PositiveDNSAnswer keeps up to 1,024 valid unscoped IP addresses, in order.
// ttl is remaining freshness, including upstream query age. Zero prevents reuse.
func PositiveDNSAnswer(addresses []netip.Addr, ttl time.Duration) (DNSAnswer, error) {
	stamp, err := dnsStamp()
	if err != nil {
		return DNSAnswer{}, err
	}
	if ttl < 0 {
		return DNSAnswer{}, &Error{Kind: "invalid_dns_lifetime"}
	}
	if len(addresses) == 0 || len(addresses) > 1024 {
		return DNSAnswer{}, &Error{Kind: "dns_limit"}
	}
	result := DNSAnswer{kind: 1, stamp: stamp, ttl: ttl, hasTTL: true, addresses: make([]native.DNSAddress, len(addresses))}
	for i, address := range addresses {
		if !address.IsValid() || address.Zone() != "" {
			return DNSAnswer{}, &Error{Kind: "invalid_dns_address"}
		}
		if address.Is4() {
			result.addresses[i].Family = 4
			b := address.As4()
			copy(result.addresses[i].Bytes[:], b[:])
		} else {
			result.addresses[i] = native.DNSAddress{Family: 6, Bytes: address.As16()}
		}
	}
	return result, nil
}

// NegativeDNSAnswer answers the complete lookup with NXDOMAIN or no usable data.
// Nil ttl does not request caching. Nonnegative TTL is also capped by the client's
// negative-cache policy; zero prevents reuse. Operational failures belong in error.
func NegativeDNSAnswer(kind DNSNegativeKind, ttl *time.Duration) (DNSAnswer, error) {
	stamp, err := dnsStamp()
	if err != nil {
		return DNSAnswer{}, err
	}
	if kind != DNSNXDomain && kind != DNSNoData {
		return DNSAnswer{}, &Error{Kind: "invalid_dns_answer"}
	}
	result := DNSAnswer{kind: uint64(kind), stamp: stamp}
	if ttl != nil {
		if *ttl < 0 {
			return DNSAnswer{}, &Error{Kind: "invalid_dns_lifetime"}
		}
		result.ttl, result.hasTTL = *ttl, true
	}
	return result, nil
}

// DNSResolver is a shared caller-owned DNS provider. Attach it with NetworkOptions.DNS.
// Clients, forks and restored pools share its callback, independently of cache sharing.
// Client shutdown never closes it. CloseContext stops new callback admission and
// waits for actual callback exit; existing cached answers and pools are unaffected.
// Close explicitly after clients: finalizers cannot safely join arbitrary Go code.
type DNSResolver struct {
	id          uint64
	lookup      DNSLookup
	closed      atomic.Bool
	stop        sync.Once
	mu          sync.Mutex
	active      map[uint64]context.CancelFunc
	causes      map[uint64]error
	cleanup     error
	failure     error
	channel     chan completion
	drained     chan struct{}
	settled     chan struct{}
	drainedOnce sync.Once
}

func (*DNSResolver) dnsOptions()        {}
func (*DNSResolver) String() string     { return "phantom.DNSResolver{[redacted]}" }
func (r *DNSResolver) GoString() string { return r.String() }

// NewDNSResolver starts bounded callback delivery, without opening a network socket.
// Callback errors preserve errors.Is/As and are not DNS negative cache entries.
func NewDNSResolver(lookup DNSLookup, options DNSResolverOptions) (*DNSResolver, error) {
	if lookup == nil {
		return nil, &Error{Kind: "invalid_dns_callback"}
	}
	if options.LookupTimeout == 0 {
		options.LookupTimeout = 2 * time.Second
	}
	if options.MaxConcurrent == 0 {
		options.MaxConcurrent = 8
	}
	if options.LookupTimeout < 0 {
		return nil, &Error{Kind: "invalid_dns_timeout"}
	}
	if err := ensureNativeIdentity(); err != nil {
		return nil, err
	}
	if err := native.LoadDNS(); err != nil {
		return nil, nativeBoundaryError(err)
	}
	pump.once.Do(func() { pump.pending = make(map[uint64]pendingOperation); go completionPump() })
	pump.mu.Lock()
	defer pump.mu.Unlock()
	if pump.failure != nil {
		return nil, pump.failure
	}
	var reply native.Reply
	if err := native.DNSNew(uint64(options.LookupTimeout), uint64(options.MaxConcurrent), &reply); err != nil {
		return nil, nativeBoundaryError(err)
	}
	if err := nativeRecordError(reply.Error); err != nil {
		return nil, err
	}
	if reply.Operation == 0 {
		return nil, &Error{Kind: "native_abi"}
	}
	owner := &DNSResolver{id: reply.Operation, lookup: lookup, active: make(map[uint64]context.CancelFunc), causes: make(map[uint64]error), channel: make(chan completion, 2), drained: make(chan struct{}), settled: make(chan struct{})}
	pump.pending[owner.id] = pendingOperation{channel: owner.channel}
	go owner.run()
	return owner, nil
}

// CloseContext cancels admitted callbacks once and waits for real return.
// A cancelled wait retains cleanup ownership; call again after callbacks can exit.
// The first unreported late callback error is returned once. Do not synchronously
// close a resolver from its callback; the callback's own context is rejected.
func (r *DNSResolver) CloseContext(ctx context.Context) error {
	if ctx == nil {
		return &Error{Kind: "invalid_context"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil || r.id == 0 {
		return nil
	}
	if lease, ok := ctx.Value(dnsCallbackKey{}).(*dnsCallbackLease); ok && lease.owner == r.id && lease.active.Load() {
		return &Error{Kind: "dns_close_from_callback"}
	}
	r.stop.Do(func() {
		r.closed.Store(true)
		var reply native.Reply
		err := nativeBoundaryError(native.DNSControl(r.id, 1, 0, &reply))
		if err == nil {
			err = nativeRecordError(reply.Error)
		}
		if err != nil {
			r.fail(err)
		}
	})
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
		return &Error{Kind: "dns_callback_cleanup", cause: err}
	}
	return nil
}

type dnsContextKey struct{}
type dnsCallbackKey struct{}
type dnsCallbackLease struct {
	owner  uint64
	active atomic.Bool
}

func (c *Client) dnsContext(ctx context.Context) context.Context {
	if c != nil && c.dnsResolver != nil && ctx != nil {
		return context.WithValue(ctx, dnsContextKey{}, c.dnsResolver)
	}
	return ctx
}
func (r *DNSResolver) retain(err error) {
	if err != nil && r.cleanup == nil {
		r.cleanup = err
	}
}

func (r *DNSResolver) run() {
	defer close(r.settled)
	for event := range r.channel {
		if event.Error != nil {
			r.fail(event.Error)
		}
		if event.kind != 9 && event.Error == nil {
			return
		}
		if err := r.poll(); err != nil {
			r.fail(err)
		}
		r.mu.Lock()
		broken := r.failure != nil
		r.mu.Unlock()
		if broken {
			select {
			case <-r.drained:
				r.mu.Lock()
				for _, cause := range r.causes {
					r.retain(cause)
				}
				clear(r.causes)
				r.mu.Unlock()
				return
			default:
			}
		}
	}
}
func (r *DNSResolver) poll() error {
	var host [253]byte
	for {
		var notice native.DNSNotice
		var reply native.Reply
		started := time.Now()
		if err := native.DNSPoll(r.id, &notice, host[:], &reply); err != nil {
			return nativeBoundaryError(err)
		}
		if err := nativeRecordError(reply.Error); err != nil {
			select {
			case <-r.drained:
				return nil
			default:
			}
			return err
		}
		if notice.Kind == 0 {
			return nil
		}
		if notice.HostLength > 253 || notice.Observed > 1 {
			return &Error{Kind: "native_abi"}
		}
		switch notice.Kind {
		case 1:
			if notice.Ticket == 0 || !utf8.Valid(host[:notice.HostLength]) {
				return &Error{Kind: "native_abi"}
			}
			r.mu.Lock()
			if _, exists := r.active[notice.Ticket]; exists {
				r.mu.Unlock()
				return &Error{Kind: "native_abi"}
			}
			callback := r.lookup
			unavailable := r.closed.Load() || r.failure != nil
			lease := &dnsCallbackLease{owner: r.id}
			lease.active.Store(true)
			ctx, cancel := context.WithDeadline(context.WithValue(context.Background(), dnsCallbackKey{}, lease), started.Add(time.Duration(notice.Remaining)))
			r.active[notice.Ticket] = cancel
			r.mu.Unlock()
			if unavailable {
				cancel()
			}
			go r.invoke(ctx, cancel, notice.Ticket, string(host[:notice.HostLength]), callback)
		case 2:
			r.mu.Lock()
			cancel := r.active[notice.Ticket]
			r.mu.Unlock()
			if cancel != nil {
				cancel()
			}
		case 3:
			r.mu.Lock()
			if original := r.causes[notice.Ticket]; original != nil {
				if notice.Observed == 0 {
					r.retain(original)
				}
				delete(r.causes, notice.Ticket)
			}
			r.mu.Unlock()
		case 4:
			r.mu.Lock()
			r.lookup = nil
			r.mu.Unlock()
			r.drainedOnce.Do(func() { close(r.drained) })
		default:
			return &Error{Kind: "native_abi"}
		}
	}
}

func (r *DNSResolver) invoke(ctx context.Context, cancel context.CancelFunc, ticket uint64, host string, callback DNSLookup) {
	var answer DNSAnswer
	var failure error
	defer func() {
		if value := recover(); value != nil {
			cause, _ := value.(error)
			failure = &Error{Kind: "dns_callback_panic", cause: cause}
		}
		if lease, ok := ctx.Value(dnsCallbackKey{}).(*dnsCallbackLease); ok {
			lease.active.Store(false)
		}
		r.complete(ticket, answer, failure)
		cancel()
		r.mu.Lock()
		delete(r.active, ticket)
		broken := r.failure != nil
		r.mu.Unlock()
		if broken {
			select {
			case r.channel <- completion{kind: 9}:
			default:
			}
		}
	}()
	var reply native.Reply
	if err := native.DNSControl(r.id, 2, ticket, &reply); err != nil {
		failure = nativeBoundaryError(err)
		return
	}
	if err := nativeRecordError(reply.Error); err != nil {
		failure = err
		return
	}
	if reply.Operation == 0 || ctx.Err() != nil || callback == nil {
		return
	}
	answer, failure = callback(ctx, host)
	if failure == nil && answer.kind == 0 {
		failure = &Error{Kind: "invalid_dns_answer"}
	}
}
func (r *DNSResolver) complete(ticket uint64, answer DNSAnswer, failure error) {
	outcome := uint64(0)
	var value *native.DNSAnswer
	if failure != nil {
		outcome = 2
		r.mu.Lock()
		r.causes[ticket] = failure
		r.mu.Unlock()
	} else if answer.kind != 0 {
		outcome = 1
		value = &native.DNSAnswer{Kind: answer.kind, Stamp: answer.stamp, TTL: uint64(answer.ttl), Addresses: unsafe.Pointer(unsafe.SliceData(answer.addresses)), Count: uint64(len(answer.addresses))}
		if answer.hasTTL {
			value.HasTTL = 1
		}
	}
	var reply native.Reply
	err := nativeBoundaryError(native.DNSReply(r.id, ticket, outcome, value, &reply))
	runtime.KeepAlive(answer)
	if err == nil {
		err = nativeRecordError(reply.Error)
	}
	if err != nil {
		// Invalid payloads and races still owe actual host handback.
		var discard native.Reply
		_ = native.DNSReply(r.id, ticket, 0, nil, &discard)
	}
	if err != nil || reply.Operation == 0 {
		r.mu.Lock()
		if original := r.causes[ticket]; original != nil {
			r.retain(original)
			delete(r.causes, ticket)
		}
		if err != nil {
			r.retain(err)
		}
		r.mu.Unlock()
	}
}
func (r *DNSResolver) fail(err error) {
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
	r.mu.Unlock()
	var reply native.Reply
	_ = native.DNSControl(r.id, 3, 0, &reply)
	select {
	case r.channel <- completion{kind: 9}:
	default:
	}
}

// The native operation pins this exact lease until terminal acknowledgement.
func dnsError(ctx context.Context, operation uint64, err error, report bool) error {
	if err == nil || ctx == nil || operation == 0 {
		return err
	}
	owner, _ := ctx.Value(dnsContextKey{}).(*DNSResolver)
	if owner == nil {
		return err
	}
	var cause native.DNSCause
	var reply native.Reply
	var observed uint64
	if report {
		observed = 1
	}
	if failure := native.DNSCauseFor(operation, observed, &cause, &reply); failure != nil {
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
	original := owner.causes[cause.Ticket]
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
	return errors.Join(err, &Error{Kind: "dns_callback", cause: original})
}
