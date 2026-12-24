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
	readBytes int
	initial   []byte
	head      *responseHead
	eof       bool
	trailers  ResponseTrailers
	part      uint64
	header    *headerCall
	redirect  *redirectCall
	logical   *logicalCall
}

type pendingOperation struct {
	channel chan completion
	output  []byte
	reserve int
}

var pump struct {
	once          sync.Once
	mu            sync.Mutex
	pending       map[uint64]pendingOperation
	headerCancels map[uint64]context.CancelFunc
	failure       error
}

var pumpReady = sync.NewCond(&pump.mu)

func startCompletionPump() {
	pump.pending = make(map[uint64]pendingOperation)
	go completionPump()
}

// The caller holds pump.mu across submission and registration.
func registerOperation(id uint64, waiter pendingOperation) {
	pump.pending[id] = waiter
	if len(pump.pending) == 1 {
		pumpReady.Signal()
	}
}

func completionPump() {
	arena := make([]byte, maxMetadata)
	data := make([]byte, max(maxChunk, native.BufferedReadCapacity()))
	fields := make([]native.OutputField, maxMetadata/int(unsafe.Sizeof(native.OutputField{})))
	hops := make([]native.Hop, maxMetadata/int(unsafe.Sizeof(native.Hop{})))
	var record native.Event
	idle := true
	for {
		if idle {
			// Park in Go between operations, leaving the OS thread free.
			pump.mu.Lock()
			for len(pump.pending) == 0 {
				pumpReady.Wait()
			}
			pump.mu.Unlock()
		}
		record = native.Event{}
		err := nativeWaitEvent(&record, fields, hops, arena, data)
		callbackDelivered := err == nil && (record.Kind == 6 || record.Kind == 7 || record.Kind == 8)
		var event completion
		if err == nil {
			event, err = eventCompletion(record, fields, hops, arena, data)
		}
		if err != nil {
			if callbackDelivered {
				// Projection failed before this invocation reached its calling goroutine.
				if record.Kind == 6 {
					_ = replyHeaderCall(record.Operation, record.Part, hookDiscard, nil)
				} else if record.Kind == 7 {
					_ = replyRedirectCall(record.Operation, record.Part, hookDiscard, 0)
				} else {
					_ = replyLogicalCall(record.Operation, record.Part, hookDiscard)
				}
			}
			pump.mu.Lock()
			pump.failure = err
			pending := pump.pending
			pump.pending = make(map[uint64]pendingOperation)
			cancels := pump.headerCancels
			pump.headerCancels = nil
			pump.mu.Unlock()
			for id, waiter := range pending {
				if cancel := cancels[id]; cancel != nil {
					cancel()
				}
				_ = control("cancel", "operation", id)
				waiter.channel <- completion{Error: &Error{Kind: "native_abi", cause: err}}
			}
			return
		}
		pump.mu.Lock()
		waiter := pump.pending[event.Operation]
		channel := waiter.channel
		// Cancellation unregisters the destination under this same lock. No
		// caller buffer may be touched after Read returns, even on cancellation.
		if channel != nil && waiter.reserve == 0 && event.readBytes != 0 {
			if event.readBytes > len(waiter.output) {
				event.Error = &Error{Kind: "native_abi"}
			} else {
				copy(waiter.output, data[:event.readBytes])
			}
		}
		var cancel context.CancelFunc
		if event.kind != 6 && event.kind != 7 && event.kind != 8 && event.kind != 9 && event.kind != 10 {
			delete(pump.pending, event.Operation)
			cancel = pump.headerCancels[event.Operation]
			delete(pump.headerCancels, event.Operation)
		}
		idle = len(pump.pending) == 0
		pump.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if channel != nil {
			if waiter.reserve != 0 && event.readBytes != 0 {
				// This buffer has no caller yet. Allocate outside the registration
				// lock, and only use the hint after receiving a full chunk.
				size := event.readBytes
				if size > waiter.reserve {
					event.Error = &Error{Kind: "native_abi"}
				} else {
					if !event.eof && size >= maxChunk {
						size = waiter.reserve
					}
					event.initial = make([]byte, event.readBytes, size)
					copy(event.initial, data[:event.readBytes])
				}
			}
			channel <- event
			if !idle && (event.kind == 1 || event.kind == 4) {
				// Give an upload producer a turn before blocking in native code.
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
	return performOperation(ctx, submit, started, accept, operationOptions{hooks: hooks})
}

var terminalChannels = sync.Pool{New: func() any { return make(chan completion, 1) }}

type operationOptions struct {
	hooks   *requestHooks
	output  []byte
	reserve int
	// The caller takes custody of terminal acknowledgement to resolve
	// cancellation and native errors before releasing the operation.
	terminal *uint64
}

func performOperation(ctx context.Context, submit func() (uint64, error), started func(), accept func(completion) error, options operationOptions) error {
	hooks, terminal := options.hooks, options.terminal
	if ctx == nil {
		return &Error{Kind: "invalid_context"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ensureNativeIdentity(); err != nil {
		return err
	}
	pump.once.Do(startCompletionPump)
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
	var channel chan completion
	if hooks != nil {
		channel = make(chan completion, 2)
	} else {
		channel = terminalChannels.Get().(chan completion)
	}
	registerOperation(operation, pendingOperation{channel: channel, output: options.output, reserve: options.reserve})
	if hooks != nil {
		if pump.headerCancels == nil {
			pump.headerCancels = make(map[uint64]context.CancelFunc)
		}
		pump.headerCancels[operation] = hooks.cancel
	}
	pump.mu.Unlock()
	done := ctx.Done()
	var stop func() bool
	if done != nil {
		stop = context.AfterFunc(ctx, func() { cancelOperation(operation, hooks) })
		defer stop()
	}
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
	var hookFailure error
	for {
		select {
		case <-done:
			cancelOperation(operation, hooks)
			if hooks == nil {
				return ctx.Err()
			}
			done = nil
		case event := <-channel:
			if event.kind == 6 || event.kind == 7 || event.kind == 8 {
				if hooks == nil {
					cancelOperation(operation, hooks)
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
			if stop != nil {
				stop()
			}
			if err := ctx.Err(); err != nil {
				if hooks != nil {
					_ = control("ack", "operation", operation)
				} else {
					cancelOperation(operation, hooks)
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
					cancelOperation(operation, hooks)
				}
				return err
			}
			if err := ctx.Err(); err != nil {
				if terminal == nil {
					cancelOperation(operation, hooks)
				}
				return err
			}
			if terminal != nil {
				return nil
			}
			// Terminal delivery consumed the only send after unregistration.
			// Cancellation may still have a send in flight.
			if hooks == nil && event.kind >= 1 && event.kind <= 5 {
				terminalChannels.Put(channel)
			}
			return control("ack", "operation", operation)
		}
	}
}

func cancelOperation(operation uint64, hooks *requestHooks) {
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
