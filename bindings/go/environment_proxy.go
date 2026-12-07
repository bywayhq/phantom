package phantom

import (
	"os"
	"strings"
)

// Capture the snapshot through Go so concurrent environment updates use the same lock.
func snapshotProxyEnvironment() []byte {
	var snapshot []byte
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		switch name {
		case "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
			"all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY":
			snapshot = append(snapshot, entry...)
			snapshot = append(snapshot, 0)
		case "REQUEST_METHOD":
			snapshot = append(snapshot, "REQUEST_METHOD=\x00"...)
		}
	}
	return snapshot
}
