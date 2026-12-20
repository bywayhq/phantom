package phantom

import (
	"context"
	"runtime"
	"sync"
	"unsafe"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

type completion struct {
	Operation uint64
	Error     *Error
	kind      uint64
	data      []byte
	head      *responseHead
	eof       bool
	trailers  ResponseTrailers
	part      uint64
	header    *headerCall
	redirect  *redirectCall
	logical   *logicalCall
}

var pump struct {
	once          sync.Once
	mu            sync.Mutex
	pending       map[uint64]chan completion
	headerCancels map[uint64]context.CancelFunc
	failure       error
}

func completionPump() {
	arena := make([]byte, maxMetadata)
	data := make([]byte, maxChunk)
	fields := make([]native.OutputField, maxMetadata/int(unsafe.Sizeof(native.OutputField{})))
	hops := make([]native.Hop, maxMetadata/int(unsafe.Sizeof(native.Hop{})))
	for {
		var native native.Event
		err := nativeWaitEvent(&native, fields, hops, arena, data)
		callbackDelivered := err == nil && (native.Kind == 6 || native.Kind == 7 || native.Kind == 8)
		var event completion
		if err == nil {
			event, err = eventCompletion(native, fields, hops, arena, data)
		}
		if err != nil {
			if callbackDelivered {
				// Projection failed before this invocation reached its calling goroutine.
				if native.Kind == 6 {
					_ = replyHeaderCall(native.Operation, native.Part, hookDiscard, nil)
				} else if native.Kind == 7 {
					_ = replyRedirectCall(native.Operation, native.Part, hookDiscard, 0)
				} else {
					_ = replyLogicalCall(native.Operation, native.Part, hookDiscard)
				}
			}
			pump.mu.Lock()
			pump.failure = err
			pending := pump.pending
			pump.pending = make(map[uint64]chan completion)
			cancels := pump.headerCancels
			pump.headerCancels = nil
			pump.mu.Unlock()
			for id, channel := range pending {
				if cancel := cancels[id]; cancel != nil {
					cancel()
				}
				_ = control("cancel", "operation", id)
				channel <- completion{Error: &Error{Kind: "native_abi", cause: err}}
			}
			return
		}
		pump.mu.Lock()
		channel := pump.pending[event.Operation]
		var cancel context.CancelFunc
		if event.kind != 6 && event.kind != 7 && event.kind != 8 && event.kind != 9 && event.kind != 10 {
			delete(pump.pending, event.Operation)
			cancel = pump.headerCancels[event.Operation]
			delete(pump.headerCancels, event.Operation)
		}
		pump.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if channel != nil {
			channel <- event
			if event.kind == 1 || event.kind == 4 {
				// Upload producers need acknowledgements and part demand to continue.
				runtime.Gosched()
			}
		} else {
			if event.header != nil {
				// No caller can take custody of an unregistered invocation.
				_ = replyHeaderCall(event.Operation, event.header.ticket, hookDiscard, nil)
			}
			if event.logical != nil {
				_ = replyLogicalCall(event.Operation, event.logical.ticket, hookDiscard)
			}
			if event.redirect != nil {
				_ = replyRedirectCall(event.Operation, event.redirect.ticket, hookDiscard, 0)
			}
			_ = control("cancel", "operation", event.Operation)
		}
	}
}

func performSubmitted(ctx context.Context, submit func() (uint64, error), started func(), accept func(completion) error) error {
	return performSubmittedWithHooks(ctx, submit, started, accept, nil)
}

func performSubmittedWithHooks(ctx context.Context, submit func() (uint64, error), started func(), accept func(completion) error, hooks *requestHooks) error {
	return performSubmittedWithCustody(ctx, submit, started, accept, hooks, nil)
}

// With terminal custody, the caller resolves cancellation and native error
// causes before acknowledging the operation, including on early return or panic.
func performSubmittedWithCustody(ctx context.Context, submit func() (uint64, error), started func(), accept func(completion) error, hooks *requestHooks, terminal *uint64) error {
	if ctx == nil {
		return &Error{Kind: "invalid_context"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ensureNativeIdentity(); err != nil {
		return err
	}
	pump.once.Do(func() { pump.pending = make(map[uint64]chan completion); go completionPump() })
	// Register before the pump can dispatch a very fast completion.
	pump.mu.Lock()
	if err := ctx.Err(); err != nil {
		pump.mu.Unlock()
		return err
	}
	if pump.failure != nil {
		err := pump.failure
		pump.mu.Unlock()
		return err
	}
	operation, err := submit()
	if err != nil {
		pump.mu.Unlock()
		return err
	}
	if operation == 0 {
		pump.mu.Unlock()
		return &Error{Kind: "native_abi"}
	}
	capacity := 1
	if hooks != nil {
		capacity = 2
	}
	channel := make(chan completion, capacity)
	pump.pending[operation] = channel
	if hooks != nil {
		if pump.headerCancels == nil {
			pump.headerCancels = make(map[uint64]context.CancelFunc)
		}
		pump.headerCancels[operation] = hooks.cancel
	}
	pump.mu.Unlock()
	cancel := func() {
		if hooks != nil {
			hooks.cancel()
			cancelHeaderRequest(operation)
			return
		}
		pump.mu.Lock()
		delete(pump.pending, operation)
		pump.mu.Unlock()
		_ = control("cancel", "operation", operation)
	}
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	if hooks != nil {
		defer func() {
			pump.mu.Lock()
			delete(pump.pending, operation)
			delete(pump.headerCancels, operation)
			pump.mu.Unlock()
			// Also reclaim custody if user code panics before terminal acknowledgement.
			_ = control("cancel", "operation", operation)
		}()
	}
	if started != nil {
		started()
	}
	done := ctx.Done()
	var hookFailure error
	for {
		select {
		case <-done:
			cancel()
			if hooks == nil {
				return ctx.Err()
			}
			done = nil
		case event := <-channel:
			if event.kind == 6 || event.kind == 7 || event.kind == 8 {
				if hooks == nil {
					cancel()
					return &Error{Kind: "native_abi"}
				}
				var err error
				if event.kind == 6 {
					err = hooks.invoke(operation, event.header)
				} else if event.kind == 7 {
					err = hooks.invokeRedirect(operation, event.redirect)
				} else {
					err = hooks.invokeLogical(operation, event.logical)
				}
				if err != nil {
					hookFailure = err
					cancelHeaderRequest(operation)
				}
				continue
			}
			stop()
			if err := ctx.Err(); err != nil {
				if hooks != nil {
					_ = control("ack", "operation", operation)
				} else {
					cancel()
				}
				return err
			}
			if hookFailure != nil {
				_ = control("ack", "operation", operation)
				return hookFailure
			}
			if terminal != nil {
				*terminal = operation
			}
			if event.Error != nil {
				if terminal != nil {
					return event.Error
				}
				failure := networkError(ctx, operation, event.Error, true)
				_ = control("ack", "operation", operation)
				return failure
			}
			if err := accept(event); err != nil {
				if terminal == nil {
					cancel()
				}
				return err
			}
			if err := ctx.Err(); err != nil {
				if terminal == nil {
					cancel()
				}
				return err
			}
			if terminal != nil {
				return nil
			}
			return control("ack", "operation", operation)
		}
	}
}
