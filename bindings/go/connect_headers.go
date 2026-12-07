package phantom

import (
	"strings"
	"unicode/utf8"
)

// ConnectHeaderKind identifies a literal field or a generated CONNECT slot.
type ConnectHeaderKind uint8

const (
	connectFieldKind              ConnectHeaderKind = 1
	connectAuthorityKind          ConnectHeaderKind = 2
	connectProxyAuthorizationKind ConnectHeaderKind = 3
)

// ConnectHeader describes one position in an ordinary proxy's CONNECT header list.
// Construct values with ConnectField, ConnectAuthority, or ConnectProxyAuthorization.
type ConnectHeader struct {
	Kind      ConnectHeaderKind `json:"kind"`
	Name      string            `json:"name"`
	Value     []byte            `json:"value,omitempty"`
	Sensitive bool              `json:"sensitive,omitempty"`
}

// ConnectField specifies a literal field, retaining its casing and sensitivity.
func ConnectField(field Header) ConnectHeader {
	return ConnectHeader{Kind: connectFieldKind, Name: field.Name, Value: field.Value, Sensitive: field.Sensitive}
}

// ConnectAuthority places the generated Host field with the supplied casing.
func ConnectAuthority(name string) ConnectHeader {
	return ConnectHeader{Kind: connectAuthorityKind, Name: name}
}

// ConnectProxyAuthorization places generated credentials with the supplied casing.
func ConnectProxyAuthorization(name string) ConnectHeader {
	return ConnectHeader{Kind: connectProxyAuthorizationKind, Name: name}
}

func validateConnectHeaders(headers []ConnectHeader, proxy *string, authenticated bool) (int, error) {
	if headers == nil {
		return 0, nil
	}
	invalid := func() (int, error) { return 0, &Error{Kind: "invalid_connect_headers"} }
	if len(headers) > 100 || proxy == nil || (!strings.HasPrefix(*proxy, "http://") && !strings.HasPrefix(*proxy, "https://")) {
		return invalid()
	}
	if len(*proxy) > maxRequestText {
		return 0, &Error{Kind: "input_limit"}
	}
	if !utf8.ValidString(*proxy) {
		return invalid()
	}
	remaining := maxRequestText - len(*proxy)
	var authority, authorization int
	for _, header := range headers {
		if len(header.Name) > remaining || len(header.Value) > remaining-len(header.Name) {
			return 0, &Error{Kind: "input_limit"}
		}
		remaining -= len(header.Name) + len(header.Value)
		if !validConnectHeaderName(header.Name) {
			return invalid()
		}
		switch header.Kind {
		case connectFieldKind:
			if strings.EqualFold(header.Name, "Host") || strings.EqualFold(header.Name, "Content-Length") ||
				strings.EqualFold(header.Name, "Transfer-Encoding") || authenticated && strings.EqualFold(header.Name, "Proxy-Authorization") {
				return invalid()
			}
			for _, value := range header.Value {
				if value != '\t' && value < ' ' || value == 0x7f {
					return invalid()
				}
			}
		case connectAuthorityKind:
			if !strings.EqualFold(header.Name, "Host") || len(header.Value) != 0 || header.Sensitive {
				return invalid()
			}
			authority++
		case connectProxyAuthorizationKind:
			if !strings.EqualFold(header.Name, "Proxy-Authorization") || len(header.Value) != 0 || header.Sensitive {
				return invalid()
			}
			authorization++
		default:
			return invalid()
		}
	}
	if authority != 1 || authorization != int(boolean(authenticated)) {
		return invalid()
	}
	return maxRequestText - len(*proxy) - remaining, nil
}

func validConnectHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for index := 0; index < len(name); index++ {
		b := name[index]
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' {
			continue
		}
		if !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(b)) {
			return false
		}
	}
	return true
}
