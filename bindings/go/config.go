package phantom

import (
	"context"
	"net"
	"time"
)

// Config selects one named or caller-owned profile and an explicit protocol.
// Context is raw/empty, profile, or an available named catalog context.
type Config struct {
	// DialContext opens a fresh plaintext TCP stream. Nil uses Phantom's socket
	// and DNS path. The callback receives "tcp" and a host:port address. Honor
	// cancellation; an opening slot remains held until the callback and any late
	// connection cleanup actually return. At most eight openings run concurrently.
	// Phantom retains TLS and pooling. Proxy, HTTP/3, DNS/source overrides and
	// DNS-based discovery cannot be combined with this direct TCP connector.
	// Close must unblock Read/Write. Missing CloseWrite is unsupported when a
	// protocol requests half-close; it never falls back to closing both directions.
	DialContext func(context.Context, string, string) (net.Conn, error)
	// RequestHooks observes each logical Do, Events send and EventSource GET.
	RequestHooks RequestHooks
	// HeaderHooks edit caller fields on Do, Events and each EventSource GET.
	// New snapshots this list. Hooks must honor cancellation and may run concurrently.
	HeaderHooks []HeaderHook
	Profile     string
	// ProfileSettings selects immutable settings instead of Profile. Supply exactly one.
	ProfileSettings *Profile
	// Protocol is required. Use "h1", "h2", "h3", or "negotiated".
	Protocol string
	Context  string
	// ProxyFromEnvironment reads the proxy environment once during New.
	// Explicit client and request routes take precedence over the snapshot.
	ProxyFromEnvironment bool
	Proxy                string
	// ProxyProtocol optionally requires HTTP/2 to the explicit HTTPS proxy.
	ProxyProtocol ProxyProtocol
	// ProxyCredentials configures HTTP Basic or SOCKS5 username/password auth.
	// It requires an explicit corresponding Proxy URL; URI credentials are rejected.
	ProxyCredentials *ProxyCredentials
	// ProxyDigestCredentials enables Digest for the explicit HTTP or HTTPS proxy.
	ProxyDigestCredentials *ProxyDigestCredentials
	// ConnectHeaders replaces the ordered CONNECT header policy for this proxy.
	ConnectHeaders []ConnectHeader
	// ConnectStrategy selects when origin TLS starts for this explicit proxy.
	ConnectStrategy ConnectStrategy
	// ProxyClientCertificate authenticates outer TLS to the explicit HTTPS proxy.
	ProxyClientCertificate *ClientCertificate
	// ConnectUDP selects a CONNECT-UDP route instead of the other proxy fields.
	ConnectUDP *ConnectUDPProxy
	// BaseURL resolves relative request URLs using the Rust client's URL rules.
	BaseURL string
	// Network optionally selects host overrides and outgoing socket bindings.
	Network *NetworkOptions
	// Pool overrides core connection retention and per-origin admission settings.
	// Nil preserves the selected profile's defaults and core defaults.
	Pool *PoolOptions
	// AdditionalRootsDER extends origin trust. ProxyAdditionalRootsDER extends
	// HTTPS-proxy trust separately. Certificates must be DER encoded.
	AdditionalRootsDER      [][]byte
	ProxyAdditionalRootsDER [][]byte
	// ServerSPKIPins accepts any of 1..32 SHA-256 leaf DER SubjectPublicKeyInfo
	// digests, in addition to normal certificate and hostname verification.
	// Nil disables pinning; a non-nil empty slice is invalid. Cleartext origins fail.
	ServerSPKIPins [][32]byte
	// ProxyServerSPKIPins applies the same policy to HTTPS-proxy TLS separately.
	// Direct routes remain usable; plaintext proxy routes fail before I/O.
	ProxyServerSPKIPins [][32]byte
	// ClientCertificate is the default parsed origin identity. Ordered overrides
	// are limited to 256 mappings and share the existing 64 KiB config command.
	ClientCertificate     *ClientCertificate
	ClientCertificatesFor []ClientCertificateOrigin
	DisableCookies        bool
	// Timeout retains the original total timeout. Do not combine it with Timeouts.Total.
	Timeout  time.Duration
	Timeouts Timeouts
	// RedirectPolicy applies to requests that do not override it. Zero follows none.
	RedirectPolicy RedirectPolicy
	// RetryPolicy enables caller retry classes. Zero enables none.
	RetryPolicy RetryPolicy
}

// ProxyCredentials is one explicit username/password pair. Empty values are
// passed to the Rust route validator. Formatting omits both credentials.
type ProxyCredentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (ProxyCredentials) String() string   { return "[redacted]" }
func (ProxyCredentials) GoString() string { return "[redacted]" }
