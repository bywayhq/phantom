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
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := syscall.CreateFile(name, syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	ready, readErr := readConnectUDPPeerReady(path)
	if err := syscall.CloseHandle(handle); err != nil {
		t.Fatal(err)
	}
	if readErr != nil || ready != nil {
		t.Fatalf("exclusive handle should leave readiness pending, got %+v, %v", ready, readErr)
	}

	ready, err = readConnectUDPPeerReady(path)
	if err != nil || ready == nil || ready.Port != 12345 {
		t.Fatalf("after handle closes, readiness = %+v, %v", ready, err)
	}
}
