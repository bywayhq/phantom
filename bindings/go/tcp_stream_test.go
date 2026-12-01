package phantom

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type tcpReadFunc func([]byte) (int, error)

func (f tcpReadFunc) Read(value []byte) (int, error) { return f(value) }

type tcpWriteFunc func([]byte) (int, error)

func (f tcpWriteFunc) Write(value []byte) (int, error) { return f(value) }

func TestTCPReadPreservesBytesBeforeEOFAndOriginalFailure(t *testing.T) {
	original := errors.New("private read cause")
	for _, failure := range []error{io.EOF, original} {
		output := make([]byte, 8)
		count, err := tcpRead(tcpReadFunc(func(value []byte) (int, error) { copy(value, "tail"); return 4, failure }), output)
		if count != 4 || string(output[:count]) != "tail" || !errors.Is(err, failure) {
			t.Fatalf("read changed n+error: count=%d error=%v", count, err)
		}
	}
}

func TestTCPWriteAdvancesShortWritesAndRetainsPartialFailure(t *testing.T) {
	input := []byte("abcdefgh")
	var received bytes.Buffer
	count, err := tcpWrite(tcpWriteFunc(func(value []byte) (int, error) { n := min(3, len(value)); received.Write(value[:n]); return n, nil }), input)
	if err != nil || count != len(input) || !bytes.Equal(received.Bytes(), input) {
		t.Fatalf("short write replayed a prefix: %q %d %v", received.Bytes(), count, err)
	}
	original := errors.New("private write cause")
	count, err = tcpWrite(tcpWriteFunc(func(value []byte) (int, error) { return 2, original }), input)
	if count != 2 || !errors.Is(err, original) {
		t.Fatalf("partial failure changed: %d %v", count, err)
	}
}

func TestTCPZeroProgressIsBoundedAndInvalidCountsFail(t *testing.T) {
	reads := 0
	_, err := tcpRead(tcpReadFunc(func([]byte) (int, error) { reads++; return 0, nil }), make([]byte, 1))
	if !errors.Is(err, io.ErrNoProgress) || reads != 100 {
		t.Fatalf("read progress bound: %d %v", reads, err)
	}
	writes := 0
	_, err = tcpWrite(tcpWriteFunc(func([]byte) (int, error) { writes++; return 0, nil }), []byte{1})
	if !errors.Is(err, io.ErrNoProgress) || writes != 100 {
		t.Fatalf("write progress bound: %d %v", writes, err)
	}
	for _, count := range []int{-1, 2} {
		if _, err := tcpRead(tcpReadFunc(func([]byte) (int, error) { return count, nil }), make([]byte, 1)); kind(err) != "invalid_tcp_read_count" {
			t.Fatal(err)
		}
		if _, err := tcpWrite(tcpWriteFunc(func([]byte) (int, error) { return count, nil }), []byte{1}); kind(err) != "invalid_tcp_write_count" {
			t.Fatal(err)
		}
	}
}

type plainTCPStub struct{}

func (*plainTCPStub) Read([]byte) (int, error)         { return 0, io.EOF }
func (*plainTCPStub) Write(value []byte) (int, error)  { return len(value), nil }
func (*plainTCPStub) Close() error                     { return nil }
func (*plainTCPStub) LocalAddr() net.Addr              { return nil }
func (*plainTCPStub) RemoteAddr() net.Addr             { return nil }
func (*plainTCPStub) SetDeadline(time.Time) error      { return nil }
func (*plainTCPStub) SetReadDeadline(time.Time) error  { return nil }
func (*plainTCPStub) SetWriteDeadline(time.Time) error { return nil }

func TestTCPMissingHalfCloseDoesNotCloseConnection(t *testing.T) {
	connection := &plainTCPStub{}
	if err := tcpCloseWrite(connection); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatal(err)
	}
	if err := validTCPConnection(connection); err != nil {
		t.Fatal(err)
	}
	var missing *plainTCPStub
	if kind(validTCPConnection(missing)) != "invalid_tcp_connection" || kind(validTCPConnection(nil)) != "invalid_tcp_connection" {
		t.Fatal("nil stream accepted")
	}
}

func TestTCPForeignPanicsAreRedactedAndRetainErrorIdentity(t *testing.T) {
	original := errors.New("sensitive transport data")
	_, err := tcpRead(tcpReadFunc(func([]byte) (int, error) { panic(original) }), make([]byte, 1))
	if !errors.Is(err, original) || err.Error() != "phantom: tcp_callback_panic" {
		t.Fatal("read panic identity or redaction changed")
	}
	_, err = tcpWrite(tcpWriteFunc(func([]byte) (int, error) { panic(original) }), []byte{1})
	if !errors.Is(err, original) {
		t.Fatal(err)
	}
}

func TestTCPCloseClassificationDoesNotDiscardJoinedLateFailure(t *testing.T) {
	original := errors.New("late transport failure")
	if !tcpExpectedClosed(&net.OpError{Op: "read", Net: "tcp", Err: net.ErrClosed}) {
		t.Fatal("ordinary close was not recognized")
	}
	if tcpExpectedClosed(errors.Join(net.ErrClosed, original)) {
		t.Fatal("joined late failure was hidden as normal close")
	}
}
