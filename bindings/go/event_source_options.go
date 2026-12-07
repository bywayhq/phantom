package phantom

import (
	"time"
	"unsafe"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

// SSEHeader places a literal field or the managed Last-Event-ID field.
// Construct values with SSEField or LastEventID.
type SSEHeader struct {
	kind  uint64
	field Header
}

// SSEField adds an ordered literal field. Use LastEventID for the managed ID.
func SSEField(field Header) SSEHeader { return SSEHeader{kind: 1, field: field} }

// LastEventID positions the managed ID, omitted until an ID is received.
// Use Last-Event-ID for h1 and last-event-id for h2/h3.
func LastEventID(name string) SSEHeader { return SSEHeader{kind: 2, field: Header{Name: name}} }

// EventSourceOptions configure a reconnecting GET on h1, h2 or h3. Client
// cookies, trust, templates and retry/redirect policies still apply. For an
// ordinary Request, including bodies or attempt budgets, use Client.Events.
type EventSourceOptions struct {
	// Nil inherits the client redirect policy; an explicit zero follows none.
	// Callbacks run in the source's hook goroutine on every proposed hop.
	// A stopped redirect fails the source's status check; Do returns its body.
	RedirectPolicy *RedirectPolicy
	// RequestHooks follows client observers for each fresh GET, including reconnects.
	RequestHooks RequestHooks
	// HeaderHooks run after client hooks on each fresh GET, including reconnects.
	// Redirects and retries reuse those edits; managed Last-Event-ID is protected.
	// Hook contexts retain opening ctx values; each GET owns cancellation.
	HeaderHooks []HeaderHook
	// SkipClientHeaderHooks leaves only this source's hooks enabled.
	SkipClientHeaderHooks bool
	// Protocol is required. Use "h1", "h2", or "h3".
	Protocol string
	// Nil keeps the default Accept and Cache-Control fields; non-nil replaces
	// the whole ordered template. Literal Last-Event-ID fields are invalid.
	Headers []SSEHeader
	Limits  *SSELimits
	// Nil uses core defaults: no idle limit, 3s initial retry and no minimum.
	// Explicit zero is passed through and validated by the core.
	IdleTimeout, InitialRetry, MinRetry *time.Duration
	// Nil permits three reconnects. Zero disables reconnects.
	MaxReconnects *uint64
	// Limits apply per attempt through its response head. ReadIdle must inherit;
	// use IdleTimeout for the event stream. Total does not cover its lifetime.
	Timeouts Timeouts
	// Proxy selects an ordinary proxy route. A pointer to an empty string selects
	// direct routing. If Proxy and ConnectUDP are nil, the client route applies.
	Proxy *string
	// ProxyProtocol optionally requires HTTP/2 to an explicit HTTPS Proxy.
	ProxyProtocol    ProxyProtocol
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
}

type eventSourceOpening struct {
	proxyCapabilities proxyCapabilities
	descriptor        native.EventSourceOpening
	headers           []native.EventSourceHeader
}

func eventSourceRedirectPolicy(client RedirectPolicy, override *RedirectPolicy) (*RedirectPolicy, error) {
	if override == nil && client.Callback == nil {
		return nil, nil
	}
	if override != nil {
		client = *override
	}
	value, err := redirectPolicyWire(client)
	return &value, err
}

func eventSourceOpeningValue(client uint64, url string, options EventSourceOptions) (eventSourceOpening, error) {
	var result eventSourceOpening
	value := &result.descriptor
	value.Client, value.URL = client, native.BorrowedString(url)
	switch options.Protocol {
	case "h1":
		value.Protocol = 1
	case "h2":
		value.Protocol = 2
	case "h3":
		value.Protocol = 3
	default:
		return result, &Error{Kind: "invalid_event_source_protocol"}
	}
	limits := SSELimits{MaxLineBytes: 64 * 1024, MaxEventBytes: 1024 * 1024}
	if options.Limits != nil {
		limits = *options.Limits
	}
	if limits.MaxLineBytes < 0 || limits.MaxEventBytes < 0 || limits.MaxLineBytes > 1024*1024 || limits.MaxEventBytes > 8*1024*1024 {
		return result, &Error{Kind: "invalid_sse_limits"}
	}
	value.Line, value.Event = uint64(limits.MaxLineBytes), uint64(limits.MaxEventBytes)
	for _, field := range []struct {
		source *time.Duration
		target *uint64
		flag   uint64
	}{{options.IdleTimeout, &value.Idle, 1}, {options.InitialRetry, &value.InitialRetry, 2}, {options.MinRetry, &value.MinRetry, 4}} {
		if field.source != nil {
			if *field.source < 0 {
				return result, &Error{Kind: "invalid_timeout"}
			}
			value.Flags |= field.flag
			*field.target = uint64(*field.source)
		}
	}
	if options.MaxReconnects != nil {
		value.Flags |= 8
		value.Maximum = *options.MaxReconnects
	}
	if options.Timeouts.ReadIdle != (Timeout{}) {
		return result, &Error{Kind: "event_source_read_idle_unsupported"}
	}
	wire, err := timeoutsWire(options.Timeouts, 0)
	if err != nil {
		return result, err
	}
	for i, field := range []wireTimeout{wire.PoolAdmission, wire.Connect, wire.ResponseHead, wire.ReadIdle, wire.Total} {
		mode := uint64(0)
		switch field.Mode {
		case "disabled":
			mode = 1
		case "limit":
			mode = 2
		}
		value.Timeouts[i] = native.Timeout{Mode: mode, Nanoseconds: pointed(field.Nanoseconds)}
	}
	proxy, credentials := options.Proxy, options.ProxyCredentials
	proxyRoute, err := prepareProxyRoute(proxyRouteInput{
		proxy: proxy, protocol: options.ProxyProtocol,
		basic: options.ProxyCredentials, digest: options.ProxyDigestCredentials,
		headers: options.ConnectHeaders, strategy: options.ConnectStrategy,
		certificate: options.ProxyClientCertificate, connectUDP: options.ConnectUDP,
	}, maxRequestText)
	if err != nil {
		return result, err
	}
	result.proxyCapabilities = proxyRoute.capabilities
	if route := options.ConnectUDP; route != nil {
		proxy, credentials = &route.Template, route.Credentials
		value.Flags |= route.Transport.code() << native.EventSourceConnectUDPShift
	}
	if digest := options.ProxyDigestCredentials; digest != nil {
		credentials = digest.wirePair()
		value.Flags |= native.EventSourceProxyDigest
		if digest.AllowLegacyMD5 {
			value.Flags |= native.EventSourceDigestMD5
		}
	}
	if credentials != nil && (proxy == nil || *proxy == "") {
		return result, &Error{Kind: "invalid_proxy_credentials"}
	}
	size := len(url)
	if proxy != nil {
		value.Flags |= 16
		if options.ConnectHeaders == nil && proxyRoute.certificateID == 0 {
			value.Proxy = native.BorrowedString(*proxy)
			size += len(*proxy)
		}
	}
	if options.ConnectStrategy == ConnectSpeculativeTLS {
		value.Flags |= native.EventSourceSpeculativeTLS
	}
	if options.ProxyProtocol == ProxyHTTP2 {
		value.Flags |= native.EventSourceProxyHTTP2
	}
	if credentials != nil {
		value.Flags |= 32
		value.Username = native.BorrowedString(credentials.Username)
		value.Password = native.BorrowedString(credentials.Password)
		size += len(credentials.Username) + len(credentials.Password)
	}
	if len(options.Headers) > 256 {
		return result, &Error{Kind: "input_limit"}
	}
	if options.Headers != nil {
		value.HeadersPresent = 1
		result.headers = make([]native.EventSourceHeader, len(options.Headers))
		for i, header := range options.Headers {
			if header.kind != 1 && header.kind != 2 {
				return result, &Error{Kind: "invalid_event_source_header"}
			}
			size += len(header.field.Name) + len(header.field.Value)
			result.headers[i] = native.EventSourceHeader{Kind: header.kind, Field: native.Field{Name: native.BorrowedString(header.field.Name), Value: native.BorrowedBytes(header.field.Value), Sensitive: boolean(header.field.Sensitive)}}
		}
		value.Headers = unsafe.Pointer(unsafe.SliceData(result.headers))
		value.HeaderCount = uint64(len(result.headers))
	}
	if size > maxRequestText {
		return result, &Error{Kind: "input_limit"}
	}
	if options.ConnectHeaders != nil || proxyRoute.certificateID != 0 {
		span, err := marshalProxyRouteOptions(*proxy, options.ConnectHeaders, proxyRoute.certificateID, maxRequestText-size)
		if err != nil {
			return result, err
		}
		value.Proxy = span
		if options.ConnectHeaders != nil {
			value.Flags |= native.EventSourceConnectHeaders
		}
		if proxyRoute.certificateID != 0 {
			value.Flags |= native.EventSourceProxyClientCertificate
		}
	}
	return result, nil
}
