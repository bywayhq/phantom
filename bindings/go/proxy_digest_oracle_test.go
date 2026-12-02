package phantom

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	digestProxyUsername = "digest-user"
	digestProxyPassword = "digest-pass"
	digestProxyRealm    = `proxy, "loopback"`
	digestProxyOpaque   = `value, "quoted"`
)

func digestProxyChallenge(algorithm, nonce string, stale bool) string {
	return fmt.Sprintf("Digest realm=%q, nonce=%q, opaque=%q, algorithm=%s, qop=\"auth,auth-int\", stale=%t",
		digestProxyRealm, nonce, digestProxyOpaque, algorithm, stale)
}

type digestProxyProof struct {
	information string
	cnonce      string
	count       string
}

var digestProxyParameter = regexp.MustCompile(`^[ \t]*([a-z][a-z0-9_-]*)[ \t]*=[ \t]*("(?:[^"\\]|\\.)*"|[^, \t"]+)[ \t]*(?:,|$)`)

func digestProxyAuthorizationFields(value string) (map[string]string, error) {
	value, ok := strings.CutPrefix(value, "Digest ")
	if !ok {
		return nil, errors.New("expected Digest proxy authorization")
	}
	fields := make(map[string]string)
	for value != "" {
		match := digestProxyParameter.FindStringSubmatch(value)
		if match == nil {
			return nil, errors.New("malformed Digest authorization parameter")
		}
		name, field := match[1], match[2]
		if _, exists := fields[name]; exists {
			return nil, fmt.Errorf("duplicate Digest authorization parameter %s", name)
		}
		if strings.HasPrefix(field, "\"") {
			var err error
			field, err = strconv.Unquote(field)
			if err != nil {
				return nil, fmt.Errorf("invalid quoted Digest parameter %s", name)
			}
		}
		fields[name] = field
		value = value[len(match[0]):]
	}
	return fields, nil
}

// Independently check qop=auth from RFC 7616 sections 3.4 and 3.5.
func verifyDigestProxyAuthorization(value, method, target, algorithm, nonce string) (digestProxyProof, error) {
	var proof digestProxyProof
	fields, err := digestProxyAuthorizationFields(value)
	if err != nil {
		return proof, err
	}
	for key, want := range map[string]string{
		"username": digestProxyUsername, "realm": digestProxyRealm, "opaque": digestProxyOpaque,
		"nonce": nonce, "uri": target, "algorithm": algorithm, "qop": "auth",
	} {
		if fields[key] != want {
			return proof, fmt.Errorf("Digest parameter %s did not match the proxy challenge or request", key)
		}
	}
	count, cnonce := fields["nc"], fields["cnonce"]
	if parsed, err := strconv.ParseUint(count, 16, 32); err != nil || parsed == 0 || len(count) != 8 {
		return proof, errors.New("invalid Digest nonce count")
	}
	if decoded, err := hex.DecodeString(cnonce); err != nil || len(decoded) != 16 {
		return proof, errors.New("invalid Digest client nonce")
	}
	if algorithm != "SHA-256" && algorithm != "MD5" {
		return proof, errors.New("unsupported algorithm in Digest oracle")
	}
	hash := func(input string) string {
		if algorithm == "MD5" {
			// Verify only the synthetic legacy-compatibility fixture.
			sum := md5.Sum([]byte(input))
			return hex.EncodeToString(sum[:])
		}
		sum := sha256.Sum256([]byte(input))
		return hex.EncodeToString(sum[:])
	}
	a1 := hash(digestProxyUsername + ":" + digestProxyRealm + ":" + digestProxyPassword)
	prefix := strings.Join([]string{a1, nonce, count, cnonce, "auth", ""}, ":")
	if fields["response"] != hash(prefix+hash(method+":"+target)) {
		return proof, errors.New("incorrect Digest proxy request hash")
	}
	response := hash(prefix + hash(":"+target))
	return digestProxyProof{
		information: fmt.Sprintf("rspauth=%q, qop=auth, cnonce=%q, nc=%s", response, cnonce, count),
		cnonce:      cnonce,
		count:       count,
	}, nil
}
