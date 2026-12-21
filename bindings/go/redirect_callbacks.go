package phantom

import (
	"context"
	"strconv"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

// RedirectDecision selects whether to follow a proposed hop, return its unread
// response, or fail the request. The zero value is invalid.
type RedirectDecision uint64

const (
	// RedirectFollow selects the proposed next request.
	RedirectFollow RedirectDecision = iota + 1
	// RedirectStop returns the current response and its unread body.
	RedirectStop
	// RedirectReject fails with a redirect error.
	RedirectReject
)

// RedirectAttempt is a validated proposal. Hop starts at one. URLs may contain
// secrets; formatting omits them. Changing this value cannot change the hop.
// URL and method text together are limited to 256 KiB before callback execution.
type RedirectAttempt struct {
	FromURL, ToURL     string
	Method, NextMethod string
	Status             int
	Hop                uint64
}

func (a RedirectAttempt) String() string {
	return "RedirectAttempt{status:" + strconv.Itoa(a.Status) + ", hop:" + strconv.FormatUint(a.Hop, 10) + "}"
}

func (a RedirectAttempt) GoString() string { return a.String() }

// RedirectCallback runs once per proposed hop, after header hooks. A failure
// returns a redirect error retaining the original error through errors.Is/As.
// Callbacks may run concurrently across requests and must honor cancellation.
// Do and Shutdown wait for actual callback return; user code is not preempted.
// Cancellation and total deadlines remain primary, retaining late errors.
// Replay safety, credential stripping and attempt budgets remain enforced.
type RedirectCallback func(context.Context, RedirectAttempt) (RedirectDecision, error)

type redirectCall struct {
	ticket  uint64
	attempt RedirectAttempt
}

func readRedirectCall(event native.Event, arena []byte) (completion, error) {
	if event.Part == 0 || event.FieldCount != 0 || event.ArenaLength != 0 || event.DataLength != 0 {
		return completion{}, &Error{Kind: "native_abi"}
	}
	var invocation native.RedirectInvocation
	if err := native.RedirectHookCopy(event.Operation, event.Part, &invocation, arena); err != nil {
		return completion{}, nativeBoundaryError(err)
	}
	if err := nativeRecordError(invocation.Error); err != nil {
		return completion{}, err
	}
	if invocation.ArenaLength > uint64(len(arena)) || invocation.Hop == 0 {
		return completion{}, &Error{Kind: "native_abi"}
	}
	switch invocation.Status {
	case 301, 302, 303, 307, 308:
	default:
		return completion{}, &Error{Kind: "native_abi"}
	}
	payload := eventArena(arena[:invocation.ArenaLength])
	from, err := payload.text(invocation.From)
	if err != nil {
		return completion{}, err
	}
	to, err := payload.text(invocation.To)
	if err != nil {
		return completion{}, err
	}
	method, err := payload.text(invocation.Method)
	if err != nil {
		return completion{}, err
	}
	next, err := payload.text(invocation.NextMethod)
	if err != nil {
		return completion{}, err
	}
	if from == "" || to == "" || method == "" || next == "" {
		return completion{}, &Error{Kind: "native_abi"}
	}
	attempt := RedirectAttempt{
		FromURL:    from,
		ToURL:      to,
		Method:     method,
		NextMethod: next,
		Status:     int(invocation.Status),
		Hop:        invocation.Hop,
	}
	return completion{
		Operation: event.Operation,
		kind:      event.Kind,
		redirect:  &redirectCall{ticket: event.Part, attempt: attempt},
	}, nil
}

func replyRedirectCall(operation, ticket, outcome uint64, decision RedirectDecision) error {
	var reply native.Reply
	if err := native.RedirectHookReply(operation, ticket, outcome, uint64(decision), &reply); err != nil {
		return nativeBoundaryError(err)
	}
	return nativeRecordError(reply.Error)
}

func (h *requestHooks) invokeRedirect(operation uint64, call *redirectCall) error {
	if call == nil {
		return &Error{Kind: "native_abi"}
	}
	// A closed invocation still needs handback after a race, bad reply or panic.
	defer func() { _ = replyRedirectCall(operation, call.ticket, hookDiscard, 0) }()
	if active, err := h.callbackActive(operation, call.ticket); err != nil || !active {
		return err
	}

	if h.redirect == nil || !h.acceptRedirectHop(call.attempt.Hop) {
		return &Error{Kind: "native_abi"}
	}
	decision, err := h.redirectDecision(call.attempt)
	if h.ctx.Err() != nil {
		return nil
	}

	outcome := hookSuccess
	if err != nil {
		outcome, decision = hookFailure, 0
	}
	return h.replyError(replyRedirectCall(operation, call.ticket, outcome, decision))
}

func (h *requestHooks) acceptRedirectHop(hop uint64) bool {
	// The core starts a new hop sequence for each reconnecting GET.
	if h.source && hop == 1 {
		h.redirectHop = 0
	}
	if hop == 0 || hop != h.redirectHop+1 {
		return false
	}
	h.redirectHop = hop
	return true
}

func (h *requestHooks) redirectDecision(attempt RedirectAttempt) (RedirectDecision, error) {
	decision, err := h.redirect(h.ctx, attempt)
	if err != nil {
		h.rememberFailure(err, "redirect")
	}
	if h.ctx.Err() == nil && err == nil && (decision < RedirectFollow || decision > RedirectReject) {
		err = &Error{Kind: "invalid_redirect_decision"}
		h.rememberFailure(err, "redirect")
	}
	return decision, err
}
