package phantom

import (
	"context"
	"io"
	"runtime"
	"time"
	"unsafe"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

// Request holds one logical request. Body is replayable and limited to 8 MiB.
type Request struct {
	// RequestHooks runs after client observers for this logical send.
	RequestHooks RequestHooks
	// HeaderHooks run after client hooks for this logical Do or Events send.
	// They run once across redirects and retries; the list is snapshotted by Do.
	HeaderHooks []HeaderHook
	Method      string
	URL         string
	Headers     []Header
	// Context selects this request's named template: navigation, fetch,
	// fetchNoStore, fetchUpload, script, stylesheet, image or font.
	// Empty inherits the client default; raw sends without a template.
	Context string
	// Trailers are emitted after the body, in order. HTTP/1 uses chunked coding;
	// HTTP/2 and HTTP/3 require lowercase names. Invalid framing fails before I/O.
	Trailers []Header
	// ExpectContinue waits after sending the head for 100 Continue before sending
	// body data. Nil disables it; zero sends without waiting. Core deadlines apply.
	ExpectContinue *time.Duration
	Body           []byte
	// PreparedBody sends a reusable native form or multipart encoding. It cannot
	// be combined with Body, Upload or UploadLength. Content-Type placement is explicit.
	PreparedBody *PreparedBody
	// Multipart streams ordered fields using core framing and one reader at a
	// time. It cannot be combined with Body, Upload, UploadLength or PreparedBody.
	Multipart *StreamingMultipart
	// Upload transfers a one-shot source to Do, which closes it exactly once,
	// including on validation failure. Read may run concurrently with Close;
	// Close must unblock Read. It cannot be combined with Body.
	Upload io.ReadCloser
	// UploadLength is nil for unknown length, or an exact byte count (including
	// zero). Checks bytes read and observed EOF; unread suffixes are not validated.
	// Streaming uploads have bounded buffering, without Body's 8 MiB size cap.
	UploadLength *uint64
	Budget       *AttemptBudget
	// TransferControl shares body-byte caps, pacing and counters. Nil disables it.
	TransferControl *TransferControl
	// Diagnostics observes one logical request, including redirects and replays.
	// The owner is single-use and remains readable after send failure/cancellation.
	Diagnostics *RequestDiagnostics
	Timeout     time.Duration
	Timeouts    Timeouts
	// ContentDecoding is opt-in and uses the request's own Accept-Encoding fields.
	ContentDecoding ContentDecoding
	// RedirectPolicy replaces the client policy. Nil inherits; an empty value disables.
	RedirectPolicy *RedirectPolicy
	// RetryPolicy replaces the client policy. Nil inherits; an empty value disables.
	RetryPolicy *RetryPolicy
	// RedirectHistoryLimit opts into first-N selected hops. Nil disables; zero is invalid.
	RedirectHistoryLimit *uint64
}

// Do returns the response head and an owned pull-driven body. Keep ctx valid until
// EOF or Body.Close; cancelling it also closes a body already returned to you.
func (c *Client) Do(ctx context.Context, request Request) (*Response, error) {
	return c.do(ctx, request, nil)
}

func (c *Client) do(ctx context.Context, request Request, events *SSELimits) (response *Response, err error) {
	var upload *uploadLifetime
	if request.Upload != nil {
		upload = &uploadLifetime{source: request.Upload}
		if request.UploadLength != nil {
			length := *request.UploadLength
			upload.length = &length
		}
	}
	if request.Multipart != nil {
		multipart := multipartUpload(request.Multipart)
		if upload == nil {
			upload = multipart
		} else {
			upload.multipart = multipart.multipart
		}
	}
	transferred := false
	defer func() {
		if !transferred {
			_ = upload.close()
			if upload != nil && upload.multipart != nil && err != nil {
				err = upload.wrap(err)
			}
		}
	}()
	if multipartConflict(request) {
		return nil, &Error{Kind: "invalid_multipart"}
	}
	if (request.Upload != nil && request.Body != nil) || (request.Upload == nil && request.UploadLength != nil) {
		return nil, &Error{Kind: "invalid_upload"}
	}
	var prepared *uint64
	if request.PreparedBody != nil {
		if request.Body != nil || request.Upload != nil || request.UploadLength != nil {
			return nil, &Error{Kind: "invalid_prepared_body"}
		}
		id := request.PreparedBody.id.Load()
		if id == 0 {
			return nil, &Error{Kind: "invalid_handle"}
		}
		prepared = &id
	}
	if ctx == nil {
		return nil, &Error{Kind: "invalid_context"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.closing.Load() || c.id.Load() == 0 {
		return nil, &Error{Kind: "client_closed"}
	}
	ctx = c.networkContext(ctx)
	var redirects *RedirectPolicy
	if request.RedirectPolicy != nil {
		snapshot, err := redirectPolicyWire(*request.RedirectPolicy)
		if err != nil {
			return nil, err
		}
		redirects = &snapshot
	} else if c.redirectPolicy.Callback != nil {
		snapshot := c.redirectPolicy
		redirects = &snapshot
	}
	var redirect RedirectCallback
	if redirects != nil {
		redirect = redirects.Callback
	}
	hookOwner, err := newRequestHooks(ctx, c.headerHooks, request.HeaderHooks, redirect, c.requestHooks, request.RequestHooks)
	if err != nil {
		return nil, err
	}
	if hookOwner != nil {
		defer hookOwner.cancel()
		if err := ensureNativeIdentity(); err != nil {
			return nil, err
		}
		if err := native.LoadHeaderHooks(); err != nil {
			return nil, nativeBoundaryError(err)
		}
		if hookOwner.phases != 0 {
			if err := native.LoadLogicalHooks(); err != nil {
				return nil, nativeBoundaryError(err)
			}
		}
		if redirect != nil && hookOwner.phases == 0 {
			if err := native.LoadRedirectHooks(); err != nil {
				return nil, nativeBoundaryError(err)
			}
		}
	}
	if events != nil {
		if err := validateSSELimits(*events); err != nil {
			return nil, err
		}
		if err := loadSSE(); err != nil {
			return nil, err
		}
		if hookOwner != nil && redirect == nil && hookOwner.phases == 0 {
			if err := native.LoadSSEHeaderHooks(); err != nil {
				return nil, nativeBoundaryError(err)
			}
		}
	}
	contextFlags, err := requestContextFlags(request.Context)
	if err != nil {
		return nil, err
	}
	if len(request.Body) > maxUpload {
		return nil, &Error{Kind: "upload_limit"}
	}
	var expectContinue *uint64
	if request.ExpectContinue != nil {
		wait := *request.ExpectContinue
		if wait < 0 {
			return nil, &Error{Kind: "invalid_expect_continue"}
		}
		nanoseconds := uint64(wait)
		expectContinue = &nanoseconds
	}
	timeouts, err := timeoutsWire(request.Timeouts, request.Timeout)
	if err != nil {
		return nil, err
	}
	decoding, err := contentDecodingWire(request.ContentDecoding)
	if err != nil {
		return nil, err
	}
	// Snapshot pointer-selected policies before native admission.
	var retries *wireRetryPolicy
	if request.RetryPolicy != nil {
		snapshot, err := retryPolicyWire(*request.RetryPolicy)
		if err != nil {
			return nil, err
		}
		retries = &snapshot
	}
	var history *uint64
	if request.RedirectHistoryLimit != nil {
		snapshot := *request.RedirectHistoryLimit
		if snapshot == 0 {
			return nil, &Error{Kind: "invalid_redirect_history"}
		}
		history = &snapshot
	}
	if len(request.Trailers) > 256 || len(request.Headers) > 256-len(request.Trailers) {
		return nil, &Error{Kind: "input_limit"}
	}
	size := len(request.URL) + len(request.Method)
	if size > 64*1024 {
		return nil, &Error{Kind: "input_limit"}
	}
	encodeHeaders := func(input []Header) ([]native.Field, error) {
		fields := make([]native.Field, 0, len(input))
		for _, header := range input {
			if len(header.Name) > 64*1024-size || len(header.Value) > 64*1024-size-len(header.Name) {
				return nil, &Error{Kind: "input_limit"}
			}
			size += len(header.Name) + len(header.Value)
			fields = append(fields, native.Field{Name: native.BorrowedString(header.Name), Value: native.BorrowedBytes(header.Value), Sensitive: boolean(header.Sensitive)})
		}
		return fields, nil
	}
	headers, err := encodeHeaders(request.Headers)
	if err != nil {
		return nil, err
	}
	trailers, err := encodeHeaders(request.Trailers)
	if err != nil {
		return nil, err
	}
	var budget *uint64
	if request.Budget != nil {
		value := request.Budget.id.Load()
		if value == 0 {
			return nil, &Error{Kind: "invalid_handle"}
		}
		budget = &value
	}
	var transfer *uint64
	if request.TransferControl != nil {
		value := request.TransferControl.id.Load()
		if value == 0 {
			return nil, &Error{Kind: "invalid_handle"}
		}
		transfer = &value
	}
	descriptor := native.Request{
		Client: c.id.Load(), Method: native.BorrowedString(request.Method), URL: native.BorrowedString(request.URL),
		Headers: unsafe.Pointer(unsafe.SliceData(headers)), HeaderCount: uint64(len(headers)),
		Trailers: unsafe.Pointer(unsafe.SliceData(trailers)), TrailerCount: uint64(len(trailers)),
		Flags: boolean(request.Body != nil) | contextFlags, Budget: pointed(budget), Transfer: pointed(transfer), PreparedBody: pointed(prepared),
	}
	for i, value := range []wireTimeout{timeouts.PoolAdmission, timeouts.Connect, timeouts.ResponseHead, timeouts.ReadIdle, timeouts.Total} {
		mode := uint64(0)
		switch value.Mode {
		case "disabled":
			mode = 1
		case "limit":
			mode = 2
		}
		descriptor.Timeouts[i] = native.Timeout{Mode: mode, Nanoseconds: pointed(value.Nanoseconds)}
	}
	if expectContinue != nil {
		descriptor.Flags |= 2
		descriptor.ExpectContinue = *expectContinue
	}
	if decoding.Mode == "advertised" {
		descriptor.Flags |= 4
		descriptor.DecodedMaximum = pointed(decoding.MaximumDecodedBytes)
	}
	var credentials []native.Span
	if redirects != nil {
		descriptor.Flags |= 8
		descriptor.RedirectMaximum = redirects.MaximumHops
		for _, name := range redirects.CredentialHeaders {
			credentials = append(credentials, native.BorrowedString(name))
		}
		descriptor.CredentialHeaders = unsafe.Pointer(unsafe.SliceData(credentials))
		descriptor.CredentialHeaderCount = uint64(len(credentials))
	}
	if history != nil {
		descriptor.Flags |= 16
		descriptor.RedirectHistory = *history
	}
	var statuses []uint16
	if retries != nil {
		descriptor.Retry, statuses = nativeRetryValue(*retries)
	}
	if request.Diagnostics != nil {
		descriptor.Diagnostics = request.Diagnostics.id.Load()
		if descriptor.Diagnostics == 0 {
			return nil, &Error{Kind: "invalid_handle"}
		}
	}
	if upload != nil {
		if err := upload.prepare(ctx, c.id.Load()); err != nil {
			return nil, err
		}
		descriptor.Upload = upload.id
	}
	err = performSubmittedWithHooks(ctx, func() (uint64, error) {
		var result native.Reply
		var err error
		if hookOwner != nil {
			if hookOwner.phases != 0 {
				options := native.LogicalHookOptions{Headers: uint64(len(hookOwner.hooks)), Redirect: boolean(redirect != nil), Phases: hookOwner.phases}
				if events != nil {
					options.Limits = &native.CallbackSSELimits{Line: uint64(events.MaxLineBytes), Event: uint64(events.MaxEventBytes)}
				}
				err = native.LogicalHookRequest(&descriptor, request.Body, &options, &result)
			} else if redirect != nil {
				var limits *native.CallbackSSELimits
				if events != nil {
					limits = &native.CallbackSSELimits{Line: uint64(events.MaxLineBytes), Event: uint64(events.MaxEventBytes)}
				}
				err = native.RedirectHookRequest(&descriptor, request.Body, uint64(len(hookOwner.hooks)), limits, &result)
			} else if events == nil {
				err = native.HeaderHookRequest(&descriptor, request.Body, uint64(len(hookOwner.hooks)), &result)
			} else {
				err = native.SSEHeaderHookRequest(&descriptor, request.Body, uint64(events.MaxLineBytes), uint64(events.MaxEventBytes), uint64(len(hookOwner.hooks)), &result)
			}
			err = nativeBoundaryError(err)
		} else if events == nil {
			err = nativeSubmit(&descriptor, request.Body, &result)
		} else {
			err = nativeSSESubmit(&descriptor, request.Body, *events, &result)
		}
		runtime.KeepAlive(headers)
		runtime.KeepAlive(trailers)
		runtime.KeepAlive(credentials)
		runtime.KeepAlive(statuses)
		runtime.KeepAlive(request)
		runtime.KeepAlive(redirects)
		runtime.KeepAlive(retries)
		if err != nil {
			return 0, err
		}
		return result.Operation, nativeRecordError(result.Error)
	}, upload.start, func(event completion) error {
		head := event.head
		if head == nil {
			return &Error{Kind: "native_abi"}
		}
		response = &Response{
			Status: head.Status, Protocol: head.Protocol, Headers: head.Headers,
			Body: newBody(ctx, c, head.Body, upload), EffectiveURL: head.EffectiveURL,
			RedirectsFollowed: head.RedirectsFollowed, ConnectionSetupRetries: head.ConnectionSetupRetries,
			DecodedContentCodings: head.DecodedContentCodings, RedirectHistory: head.RedirectHistory,
		}
		return nil
	}, hookOwner)
	runtime.KeepAlive(request.Budget)
	runtime.KeepAlive(request.TransferControl)
	runtime.KeepAlive(request.Diagnostics)
	runtime.KeepAlive(request.PreparedBody)
	runtime.KeepAlive(c)
	if err != nil {
		if response != nil {
			_ = response.Body.Close()
		}
		upload.close()
		return nil, upload.wrap(hookOwner.wrap(err))
	}
	transferred = true
	return response, nil
}
