package phantom

import (
	"strings"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

// ProxyDigestCredentials enables Digest authentication to an explicit HTTP or
// HTTPS proxy. Set AllowLegacyMD5 to permit legacy MD5 challenges.
// Credentials use printable ASCII. Username must be nonempty, contain no colon,
// and be at most 1024 bytes. Password is limited to 4096 bytes.
type ProxyDigestCredentials struct {
	Username       string `json:"username"`
	Password       string `json:"password"`
	AllowLegacyMD5 bool   `json:"allow_legacy_md5,omitempty"`
}

func (ProxyDigestCredentials) String() string   { return "[redacted]" }
func (ProxyDigestCredentials) GoString() string { return "[redacted]" }

func (credentials *ProxyDigestCredentials) wirePair() *ProxyCredentials {
	return &ProxyCredentials{Username: credentials.Username, Password: credentials.Password}
}

func validateProxyDigest(credentials *ProxyDigestCredentials, proxy *string, basic *ProxyCredentials) error {
	if credentials != nil && (basic != nil || proxy == nil || (!strings.HasPrefix(*proxy, "http://") && !strings.HasPrefix(*proxy, "https://"))) {
		return &Error{Kind: "invalid_proxy_credentials"}
	}
	return nil
}

func loadProxyDigest(selected bool) error {
	if !selected {
		return nil
	}
	if err := ensureNativeIdentity(); err != nil {
		return err
	}
	return nativeBoundaryError(native.LoadProxyDigest())
}
