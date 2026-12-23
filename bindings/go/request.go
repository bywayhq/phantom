package phantom

import (
	"context"
	"io"
	"runtime"
	"time"
)

// Header templates for Config.Context and Request.Context. An empty request
// context inherits the client default. ContextProfile selects the attached
// template when constructing a client.
const (
	ContextProfile      = "profile"
	ContextRaw          = "raw"
	ContextNavigation   = "navigation"
	ContextFetch        = "fetch"
	ContextFetchNoStore = "fetchNoStore"
	ContextFetchUpload  = "fetchUpload"
	ContextScript       = "script"
	ContextStylesheet   = "stylesheet"
	ContextImage        = "image"
	ContextFont         = "font"
)

// NewRequest inherits the client's settings. Do validates the method and URL.
func NewRequest(method, url string) Request {
	return Request{Method: method, URL: url}
}

// NewGetRequest builds a GET request for an absolute URL or a path under BaseURL.
func NewGetRequest(url string) Request {
	return NewRequest("GET", url)
}

// Request holds one logical request. Body is replayable and limited to 8 MiB.
type Request struct {
	// RequestHooks runs after client observers for this logical send.
	RequestHooks RequestHooks
	// HeaderHooks run after any client header hooks. Do and Events snapshot this
	// list and run the hooks once across redirects and retries.
	HeaderHooks []HeaderHook
	// SkipClientHeaderHooks disables inherited header hooks for this logical send.
	SkipClientHeaderHooks bool

	Method  string
	URL     string
	Headers []Header
	// Context selects a header template such as ContextFetch.
	// Empty inherits the client default. ContextRaw omits the template.
	Context string
	// Protocol overrides the client protocol with "h1", "h2", "h3", or
	// "negotiated". Empty inherits the client protocol.
	Protocol string
	// Proxy selects an ordinary proxy route. A pointer to an empty string selects
	// direct routing. If Proxy and ConnectUDP are nil, the client route applies.
	Proxy *string
	// ProxyProtocol optionally requires HTTP/2 to an explicit HTTPS Proxy.
	ProxyProtocol ProxyProtocol
	// ProxyCredentials belongs to the explicitly selected nonempty Proxy.
	ProxyCredentials *ProxyCredentials
	// ProxyDigestCredentials enables Digest for the explicit HTTP or HTTPS proxy.
	ProxyDigestCredentials *ProxyDigestCredentials
	// ConnectHeaders replaces the ordered CONNECT header policy for this proxy.
	ConnectHeaders []ConnectHeader
	// ConnectStrategy selects when origin TLS starts for this explicit proxy.
	ConnectStrategy ConnectStrategy
	// ProxyClientCertificate authenticates outer TLS to the explicit HTTPS proxy.
	ProxyClientCertificate *ClientCertificate
	// ConnectUDP overrides the route with a CONNECT-UDP proxy.
	ConnectUDP *ConnectUDPProxy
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

// Preserve error precedence around hook loading and descriptor preparation.
const requestEarlyProxyCapabilities = proxyCertificateCapability | proxyStrategyCapability | proxyHeadersCapability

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
	proxyRoute, err := prepareProxyRoute(proxyRouteInput{
		proxy: request.Proxy, protocol: request.ProxyProtocol,
		basic: request.ProxyCredentials, digest: request.ProxyDigestCredentials,
		headers: request.ConnectHeaders, strategy: request.ConnectStrategy,
		certificate: request.ProxyClientCertificate, connectUDP: request.ConnectUDP,
	}, maxRequestText)
	if err != nil {
		return nil, err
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
	inherited := c.headerHooks
	if request.SkipClientHeaderHooks {
		inherited = nil
	}
	hookOwner, err := newRequestHooks(ctx, inherited, request.HeaderHooks, redirect, c.requestHooks, request.RequestHooks)
	if err != nil {
		return nil, err
	}
	if hookOwner != nil {
		defer hookOwner.cancel()
	}
	if err := (proxyRoute.capabilities & requestEarlyProxyCapabilities).load(); err != nil {
		return nil, err
	}
	if err := loadRequestCapabilities(hookOwner, events); err != nil {
		return nil, err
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
	var submission requestSubmission
	if err := submission.prepare(c, &request, requestWireOptions{
		prepared: prepared, contextFlags: contextFlags, timeouts: timeouts,
		expectContinue: expectContinue, decoding: decoding, redirects: redirects, proxyCertificate: proxyRoute.certificateID,
		history: history, retries: retries,
	}); err != nil {
		return nil, err
	}
	if err := (proxyRoute.capabilities &^ requestEarlyProxyCapabilities).load(); err != nil {
		return nil, err
	}
	if submission.options != nil {
		if err := loadRequestOptions(); err != nil {
			return nil, err
		}
	}
	var uploadID uint64
	if upload != nil {
		if err := upload.prepare(ctx, c.id.Load()); err != nil {
			return nil, err
		}
		uploadID = upload.id
	}
	err = performSubmittedWithHooks(ctx, func() (uint64, error) {
		operation, err := submission.submit(request.Body, uploadID, hookOwner, events)
		runtime.KeepAlive(request)
		runtime.KeepAlive(redirects)
		runtime.KeepAlive(retries)
		return operation, err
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
		response.Body.sizeHint = head.bodySizeHint()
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
