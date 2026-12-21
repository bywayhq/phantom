package phantom

// Header retains one field's position, name and byte value. Duplicate names work.
type Header struct {
	Name  string `json:"name"`
	Value []byte `json:"value"`
	// Sensitive requests never-indexed H2/H3 encoding, subject to the profile's
	// cookie-crumb policy. On responses it reports the retained wire marker.
	// HTTP/1 field bytes are unchanged.
	Sensitive bool `json:"sensitive,omitempty"`
}

func sameHeaderName(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range len(left) {
		a, b := left[i], right[i]
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}
