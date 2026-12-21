package phantom

import (
	"context"
	"errors"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

const (
	hookSuccess uint64 = 0
	hookFailure uint64 = 1
	hookDiscard uint64 = 2
)

type requestHooks struct {
	ctx    context.Context
	cancel context.CancelFunc

	hooks       []HeaderHook
	next        uint64
	redirect    RedirectCallback
	redirectHop uint64
	logical     []RequestHooks
	phases      uint64

	source         bool
	sourceOwner    *eventSourceHooks
	priorOperation uint64
	sourcePrior    *sourceHookFailure

	failure     error
	failureKind string
	secondary   error
}

func newRequestHooks(ctx context.Context, client, request []HeaderHook, redirect RedirectCallback, logical ...RequestHooks) (*requestHooks, error) {
	hooks, err := snapshotHeaderHooks(client, request)
	if err != nil {
		return nil, err
	}
	observers, phases := snapshotRequestHooks(logical...)
	if len(hooks) == 0 && redirect == nil && phases == 0 {
		return nil, nil
	}

	derived, cancel := context.WithCancel(ctx)
	return &requestHooks{
		ctx: derived, cancel: cancel,
		hooks: hooks, redirect: redirect,
		logical: observers, phases: phases,
	}, nil
}

func (h *requestHooks) callbackActive(operation, ticket uint64) (bool, error) {
	if h.ctx.Err() != nil {
		return false, nil
	}
	if !h.source {
		return true, nil
	}

	var reply native.Reply
	if err := native.EventSourceHooksActive(operation, ticket, &reply); err != nil {
		return false, nativeBoundaryError(err)
	}
	if err := nativeRecordError(reply.Error); err != nil {
		return false, err
	}
	if reply.Operation > 1 {
		return false, &Error{Kind: "native_abi"}
	}
	return reply.Operation == 1, nil
}

func (h *requestHooks) replyError(err error) error {
	if failure, ok := err.(*Error); ok && failure.Kind == "header_hook_closed" {
		return nil
	}
	if err != nil && h.ctx.Err() != nil {
		return nil
	}
	return err
}

func (h *requestHooks) rememberFailure(err error, kind string) {
	if h.failure == nil {
		h.failure, h.failureKind = err, kind
	} else if h.secondary == nil {
		h.secondary = err
	}
	// Publish the actual Go failure before replying: the core can deliver its
	// terminal source result as soon as the reply is accepted.
	if h.sourceOwner != nil && err != h.ctx.Err() {
		h.sourceOwner.rememberInvocation(h.sourceOwner.operation.Load(), h)
	}
}

func (h *requestHooks) wrap(err error) error {
	if h == nil || err == nil || h.failure == nil {
		return err
	}
	var primary *Error
	if errors.As(err, &primary) {
		copy := *primary
		copy.cause = errors.Join(err, h.failure, h.secondary)
		return &copy
	}
	kind := h.failureKind
	if errors.Is(err, context.Canceled) {
		kind = "cancelled"
	} else if errors.Is(err, context.DeadlineExceeded) {
		kind = "timeout"
	}
	return &Error{Kind: kind, cause: errors.Join(err, h.failure, h.secondary)}
}
