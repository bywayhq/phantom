package phantom

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestConnectUDPPeerReadinessRetriesWindowsSharingViolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ready.json")
	if err := os.WriteFile(path, []byte(`{"port":12345}`), 0600); err != nil {
		t.Fatal(err)
	}
	sharing := &os.PathError{Op: "open", Path: path, Err: syscall.Errno(32)}
	if ready, err := decodeConnectUDPPeerReady(nil, sharing); ready != nil || err != nil {
		t.Fatalf("sharing violation should leave readiness pending, got %+v, %v", ready, err)
	}
	denied := &os.PathError{Op: "open", Path: path, Err: syscall.ERROR_ACCESS_DENIED}
	if ready, err := decodeConnectUDPPeerReady(nil, denied); ready != nil || err == nil {
		t.Fatalf("access denied should fail immediately, got %+v, %v", ready, err)
	}

	ready, err := readConnectUDPPeerReady(path)
	if err != nil || ready == nil || ready.Port != 12345 {
		t.Fatalf("after a successful read, readiness = %+v, %v", ready, err)
	}
}
