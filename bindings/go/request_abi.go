package phantom

import (
	"runtime"
	"sync"
	"unsafe"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

const maxRequestText = 64 * 1024

type requestWireOptions struct {
	prepared         *uint64
	contextFlags     uint64
	proxyCertificate uint64
	timeouts         wireTimeouts
	expectContinue   *uint64
	decoding         wireContentDecoding
	redirects        *RedirectPolicy
	history          *uint64
	retries          *wireRetryPolicy
}

// requestSubmission keeps the encoded arrays alive through one synchronous ABI call.
type requestSubmission struct {
	descriptor  *native.Request
	options     *native.RequestOptions
	headers     []native.Field
	trailers    []native.Field
	credentials []native.Span
	statuses    []uint16
}

func loadRequestCapabilities(hookOwner *requestHooks, events *SSELimits) error {
	// Hook capability failures take precedence over SSE option validation.
	if hookOwner != nil {
		if err := ensureNativeIdentity(); err != nil {
			return err
		}
		if err := native.LoadHeaderHooks(); err != nil {
			return nativeBoundaryError(err)
		}
		if hookOwner.phases != 0 {
			if err := native.LoadLogicalHooks(); err != nil {
				return nativeBoundaryError(err)
			}
		}
		if hookOwner.redirect != nil && hookOwner.phases == 0 {
			if err := native.LoadRedirectHooks(); err != nil {
				return nativeBoundaryError(err)
			}
		}
	}
	if events != nil {
		if err := validateSSELimits(*events); err != nil {
			return err
		}
		if err := loadSSE(); err != nil {
			return err
		}
		if hookOwner != nil && hookOwner.redirect == nil && hookOwner.phases == 0 {
			if err := native.LoadSSEHeaderHooks(); err != nil {
				return nativeBoundaryError(err)
			}
		}
	}
	return nil
}

func loadRequestOptions() error {
	if err := ensureNativeIdentity(); err != nil {
		return err
	}
	return nativeBoundaryError(native.LoadRequestOptions())
}

func requestOptionsWire(request *Request, redirects *RedirectPolicy, proxyCertificate uint64, remaining int) (*native.RequestOptions, error) {
	var options native.RequestOptions
	switch request.Protocol {
	case "":
	case "h1":
		options.Protocol = native.RequestProtocolH1
	case "h2":
		options.Protocol = native.RequestProtocolH2
	case "h3":
		options.Protocol = native.RequestProtocolH3
	case "negotiated":
		options.Protocol = native.RequestProtocolNegotiated
	default:
		return nil, &Error{Kind: "invalid_protocol"}
	}
	credentials := request.ProxyCredentials
	if proxy := request.ConnectUDP; proxy != nil {
		options.Route = native.RequestRouteProxy + proxy.Transport.code()
		options.Proxy = native.BorrowedString(proxy.Template)
		credentials = proxy.Credentials
	} else if request.Proxy != nil {
		if proxy := *request.Proxy; proxy == "" {
			options.Route = native.RequestRouteDirect
		} else {
			options.Route = native.RequestRouteProxy
			options.Proxy = native.BorrowedString(proxy)
		}
	}
	if request.ConnectStrategy == ConnectSpeculativeTLS {
		options.Flags |= native.RequestOptionsSpeculativeTLS
	}
	if request.ProxyProtocol == ProxyHTTP2 {
		options.Flags |= native.RequestOptionsProxyHTTP2
	}
	if digest := request.ProxyDigestCredentials; digest != nil {
		credentials = digest.wirePair()
		options.Flags |= native.RequestOptionsProxyDigest
		if digest.AllowLegacyMD5 {
			options.Flags |= native.RequestOptionsDigestMD5
		}
	}
	if credentials != nil {
		if options.Route < native.RequestRouteProxy {
			return nil, &Error{Kind: "invalid_proxy_credentials"}
		}
		options.Flags |= native.RequestOptionsCredentials
		options.Username = native.BorrowedString(credentials.Username)
		options.Password = native.BorrowedString(credentials.Password)
	}
	for _, field := range [...]native.Span{options.Username, options.Password} {
		if field.Length > uint64(remaining) {
			return nil, &Error{Kind: "input_limit"}
		}
		remaining -= int(field.Length)
	}
	if redirects != nil {
		for _, name := range redirects.CredentialHeaders {
			if len(name) > remaining {
				return nil, &Error{Kind: "input_limit"}
			}
			remaining -= len(name)
		}
	}
	if request.ConnectHeaders != nil || proxyCertificate != 0 {
		span, err := marshalProxyRouteOptions(*request.Proxy, request.ConnectHeaders, proxyCertificate, remaining)
		if err != nil {
			return nil, err
		}
		options.Proxy = span
		if request.ConnectHeaders != nil {
			options.Flags |= native.RequestOptionsConnectHeaders
		}
		if proxyCertificate != 0 {
			options.Flags |= native.RequestOptionsProxyClientCertificate
		}
	} else if options.Proxy.Length > uint64(remaining) {
		return nil, &Error{Kind: "input_limit"}
	}
	return &options, nil
}

var requestDescriptors = sync.Pool{New: func() any { return new(native.Request) }}

func (s *requestSubmission) prepare(c *Client, request *Request, wire requestWireOptions) error {
	if len(request.Trailers) > 256 || len(request.Headers) > 256-len(request.Trailers) {
		return &Error{Kind: "input_limit"}
	}
	size := len(request.URL)
	if size > maxRequestText || len(request.Method) > maxRequestText-size {
		return &Error{Kind: "input_limit"}
	}
	size += len(request.Method)
	encodeHeaders := func(input []Header) ([]native.Field, error) {
		fields := make([]native.Field, 0, len(input))
		for _, header := range input {
			if len(header.Name) > maxRequestText-size || len(header.Value) > maxRequestText-size-len(header.Name) {
				return nil, &Error{Kind: "input_limit"}
			}
			size += len(header.Name) + len(header.Value)
			fields = append(fields, native.Field{Name: native.BorrowedString(header.Name), Value: native.BorrowedBytes(header.Value), Sensitive: boolean(header.Sensitive)})
		}
		return fields, nil
	}
	headers, err := encodeHeaders(request.Headers)
	if err != nil {
		return err
	}
	trailers, err := encodeHeaders(request.Trailers)
	if err != nil {
		return err
	}
	if request.Protocol != "" || request.Proxy != nil || request.ProxyCredentials != nil || request.ProxyDigestCredentials != nil || request.ConnectUDP != nil {
		s.options, err = requestOptionsWire(request, wire.redirects, wire.proxyCertificate, maxRequestText-size)
		if err != nil {
			return err
		}
	}
	var budget *uint64
	if request.Budget != nil {
		value := request.Budget.id.Load()
		if value == 0 {
			return &Error{Kind: "invalid_handle"}
		}
		budget = &value
	}
	var transfer *uint64
	if request.TransferControl != nil {
		value := request.TransferControl.id.Load()
		if value == 0 {
			return &Error{Kind: "invalid_handle"}
		}
		transfer = &value
	}
	s.headers, s.trailers = headers, trailers
	descriptor := requestDescriptors.Get().(*native.Request)
	*descriptor = native.Request{
		Client: c.id.Load(), Method: native.BorrowedString(request.Method), URL: native.BorrowedString(request.URL),
		Headers: unsafe.Pointer(unsafe.SliceData(headers)), HeaderCount: uint64(len(headers)),
		Trailers: unsafe.Pointer(unsafe.SliceData(trailers)), TrailerCount: uint64(len(trailers)),
		Flags: boolean(request.Body != nil) | wire.contextFlags, Budget: pointed(budget), Transfer: pointed(transfer), PreparedBody: pointed(wire.prepared),
	}
	for i, value := range []wireTimeout{wire.timeouts.PoolAdmission, wire.timeouts.Connect, wire.timeouts.ResponseHead, wire.timeouts.ReadIdle, wire.timeouts.Total} {
		mode := uint64(0)
		switch value.Mode {
		case "disabled":
			mode = 1
		case "limit":
			mode = 2
		}
		descriptor.Timeouts[i] = native.Timeout{Mode: mode, Nanoseconds: pointed(value.Nanoseconds)}
	}
	if wire.expectContinue != nil {
		descriptor.Flags |= 2
		descriptor.ExpectContinue = *wire.expectContinue
	}
	if wire.decoding.Mode == "advertised" {
		descriptor.Flags |= 4
		descriptor.DecodedMaximum = pointed(wire.decoding.MaximumDecodedBytes)
	}
	if wire.redirects != nil {
		descriptor.Flags |= 8
		descriptor.RedirectMaximum = wire.redirects.MaximumHops
		for _, name := range wire.redirects.CredentialHeaders {
			s.credentials = append(s.credentials, native.BorrowedString(name))
		}
		descriptor.CredentialHeaders = unsafe.Pointer(unsafe.SliceData(s.credentials))
		descriptor.CredentialHeaderCount = uint64(len(s.credentials))
	}
	if wire.history != nil {
		descriptor.Flags |= 16
		descriptor.RedirectHistory = *wire.history
	}
	if wire.retries != nil {
		descriptor.Retry, s.statuses = nativeRetryValue(*wire.retries)
	}
	if request.Diagnostics != nil {
		descriptor.Diagnostics = request.Diagnostics.id.Load()
		if descriptor.Diagnostics == 0 {
			return &Error{Kind: "invalid_handle"}
		}
	}
	s.descriptor = descriptor
	return nil
}

func (s *requestSubmission) submit(body []byte, uploadID uint64, hookOwner *requestHooks, events *SSELimits) (uint64, error) {
	s.descriptor.Upload = uploadID
	result := operationReplies.Get().(*native.Reply)
	*result = native.Reply{}
	defer operationReplies.Put(result)
	defer func() {
		// The descriptor borrows request data only for the synchronous ABI call.
		*s.descriptor = native.Request{}
		requestDescriptors.Put(s.descriptor)
		s.descriptor = nil
	}()
	var err error
	if options := s.options; options != nil {
		if hookOwner != nil {
			options.HeaderHooks = uint64(len(hookOwner.hooks))
			options.HookPhases = hookOwner.phases
			if hookOwner.redirect != nil {
				options.Flags |= native.RequestOptionsRedirect
			}
		}
		if events != nil {
			options.Flags |= native.RequestOptionsSSE
			options.SSELine = uint64(events.MaxLineBytes)
			options.SSEEvent = uint64(events.MaxEventBytes)
		}
		err = nativeBoundaryError(native.SubmitWithOptions(s.descriptor, body, options, result))
	} else if hookOwner != nil {
		hasRedirect := hookOwner.redirect != nil
		var limits *native.CallbackSSELimits
		if events != nil && (hookOwner.phases != 0 || hasRedirect) {
			limits = &native.CallbackSSELimits{Line: uint64(events.MaxLineBytes), Event: uint64(events.MaxEventBytes)}
		}
		headers := uint64(len(hookOwner.hooks))
		switch {
		case hookOwner.phases != 0:
			options := native.LogicalHookOptions{Headers: headers, Redirect: boolean(hasRedirect), Phases: hookOwner.phases, Limits: limits}
			err = native.LogicalHookRequest(s.descriptor, body, &options, result)
		case hasRedirect:
			err = native.RedirectHookRequest(s.descriptor, body, headers, limits, result)
		case events == nil:
			err = native.HeaderHookRequest(s.descriptor, body, headers, result)
		default:
			err = native.SSEHeaderHookRequest(s.descriptor, body, uint64(events.MaxLineBytes), uint64(events.MaxEventBytes), headers, result)
		}
		err = nativeBoundaryError(err)
	} else if events == nil {
		err = nativeSubmit(s.descriptor, body, result)
	} else {
		err = nativeSSESubmit(s.descriptor, body, *events, result)
	}
	runtime.KeepAlive(s.headers)
	runtime.KeepAlive(s.trailers)
	runtime.KeepAlive(s.credentials)
	runtime.KeepAlive(s.statuses)
	if err != nil {
		return 0, err
	}
	return result.Operation, nativeRecordError(result.Error)
}

func boolean(value bool) uint64 {
	if value {
		return 1
	}
	return 0
}

func requestContextFlags(context string) (uint64, error) {
	var code uint64
	switch context {
	case "":
	case ContextRaw:
		code = 1
	case ContextNavigation:
		code = 2
	case ContextFetch:
		code = 3
	case ContextFetchNoStore:
		code = 4
	case ContextFetchUpload:
		code = 5
	case ContextScript:
		code = 6
	case ContextStylesheet:
		code = 7
	case ContextImage:
		code = 8
	case ContextFont:
		code = 9
	default:
		return 0, &Error{Kind: "invalid_context"}
	}
	return code << 5, nil
}

func pointed(value *uint64) uint64 {
	if value == nil {
		return 0
	}
	return *value
}

func nativeRetryValue(value wireRetryPolicy) (*native.Retry, []uint16) {
	result := &native.Retry{}
	if item := value.Connection; item != nil {
		result.Flags |= 1
		result.ConnectionMaximum = item.Maximum
		result.ConnectionDelay = item.DelayNS
		if item.MaximumDelayNS != nil {
			result.Flags |= 2
			result.ConnectionMaximumDelay = *item.MaximumDelayNS
		}
		if item.FullJitter {
			result.Flags |= 4
		}
	}
	var statuses []uint16
	if item := value.Status; item != nil {
		result.Flags |= 8
		result.StatusMaximum = item.Maximum
		result.StatusDelay = item.DelayNS
		for _, status := range item.Statuses {
			statuses = append(statuses, uint16(status))
		}
		result.Statuses = unsafe.Pointer(unsafe.SliceData(statuses))
		result.StatusCount = uint64(len(statuses))
		if item.MaximumDelayNS != nil {
			result.Flags |= 16
			result.StatusMaximumDelay = *item.MaximumDelayNS
		}
		if item.FullJitter {
			result.Flags |= 32
		}
		if item.RetryAfterLimitNS != nil {
			result.Flags |= 64
			result.RetryAfter = *item.RetryAfterLimitNS
		}
	}
	if value.ReusedConnectionReplay {
		result.Flags |= 128
	}
	if value.UnprocessedReplays != nil {
		result.Flags |= 256
		result.Unprocessed = *value.UnprocessedReplays
	}
	if value.MaximumRetries != nil {
		result.Flags |= 512
		result.Maximum = *value.MaximumRetries
	}
	if value.HTTP2Fallback {
		result.Flags |= 1024
	}
	return result, statuses
}
