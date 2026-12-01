package phantom

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

type shortTCPConnection struct {
	net.Conn
	maximum atomic.Int32
}

func (c *shortTCPConnection) Write(value []byte) (int, error) {
	if len(value) > maxChunk {
		return 0, errors.New("unbounded TCP write")
	}
	for previous := c.maximum.Load(); int(previous) < len(value); previous = c.maximum.Load() {
		if c.maximum.CompareAndSwap(previous, int32(len(value))) {
			break
		}
	}
	return c.Conn.Write(value[:min(7, len(value))])
}
func (c *shortTCPConnection) CloseWrite() error { return tcpCloseWrite(c.Conn) }

func TestNativeTCPConnectorPreservesAuthorityReuseAndShortWrites(t *testing.T) {
	var dials atomic.Int32
	input := []byte(strings.Repeat("abc", 30000))
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Host, "caller.phantom.invalid:") {
			t.Error("connector changed HTTP authority")
		}
		// net/http may drain the request body when the response starts.
		body, err := io.ReadAll(io.LimitReader(r.Body, int64(len(input)+1)))
		if err != nil || len(body) != len(input) {
			t.Errorf("echo request body: length=%d error=%v", len(body), err)
			http.Error(w, "bad request body", http.StatusBadRequest)
			return
		}
		if _, err := w.Write(body); err != nil {
			t.Errorf("echo response body: %v", err)
		}
	}))
	defer peer.Close()
	var stream atomic.Pointer[shortTCPConnection]
	client := hookClient(t, Config{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || !strings.HasPrefix(address, "caller.phantom.invalid:") {
			t.Error("connector target changed")
		}
		dials.Add(1)
		raw, err := (&net.Dialer{}).DialContext(ctx, network, peer.Listener.Addr().String())
		if err != nil {
			return nil, err
		}
		connection := &shortTCPConnection{Conn: raw}
		stream.Store(connection)
		return connection, nil
	}})
	_, port, _ := net.SplitHostPort(peer.Listener.Addr().String())
	for range 2 {
		response, err := client.Do(context.Background(), Request{Method: "POST", URL: "http://caller.phantom.invalid:" + port + "/", Body: input})
		if err != nil {
			t.Fatal(err)
		}
		body, err := response.Body.ReadAll(len(input) + 1)
		if err != nil || string(body) != string(input) {
			t.Fatalf("short write body: length=%d error=%v", len(body), err)
		}
	}
	if dials.Load() != 1 || stream.Load() == nil || stream.Load().maximum.Load() > maxChunk {
		t.Fatalf("pool reuse or credit changed: dials=%d", dials.Load())
	}
}

type failedReadTCP struct {
	plainTCPStub
	reader                                *bytes.Reader
	cause                                 error
	request                               bytes.Buffer
	requestRead, entered, release, closed chan struct{}
	requestOnce, enterOnce, closeOnce     sync.Once
}

func (c *failedReadTCP) Write(value []byte) (int, error) {
	n, err := c.request.Write(value)
	if bytes.HasSuffix(c.request.Bytes(), []byte("\r\n\r\n")) {
		c.requestOnce.Do(func() { close(c.requestRead) })
	}
	return n, err
}

func (c *failedReadTCP) Read(value []byte) (int, error) {
	select {
	case <-c.requestRead:
	case <-c.closed:
		return 0, net.ErrClosed
	}
	if c.reader.Len() != 0 {
		return c.reader.Read(value)
	}
	c.enterOnce.Do(func() { close(c.entered) })
	select {
	case <-c.release:
		return 0, c.cause
	case <-c.closed:
		return 0, net.ErrClosed
	}
}
func (c *failedReadTCP) Close() error    { c.closeOnce.Do(func() { close(c.closed) }); return nil }
func (*failedReadTCP) CloseWrite() error { return nil }

func TestNativeTCPConnectorRetainsBodyAndSSEReadCauses(t *testing.T) {
	for _, events := range []bool{false, true} {
		t.Run(map[bool]string{false: "body", true: "SSE"}[events], func(t *testing.T) {
			original := errors.New("private stream read error")
			contentType, body := "text/plain", "prefix"
			if events {
				contentType, body = "text/event-stream", "data: first\n\n"
			}
			stream := &failedReadTCP{
				reader:      bytes.NewReader([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\nContent-Type: " + contentType + "\r\n\r\n" + body)),
				cause:       original,
				requestRead: make(chan struct{}),
				entered:     make(chan struct{}),
				release:     make(chan struct{}),
				closed:      make(chan struct{}),
			}
			client := hookClient(t, Config{DialContext: func(context.Context, string, string) (net.Conn, error) { return stream, nil }})
			defer stream.Close()
			result := make(chan error, 1)
			if events {
				response, err := client.Events(context.Background(), Request{Method: "GET", URL: "http://stream.phantom.invalid/"}, nil)
				if err != nil {
					t.Fatal(err)
				}
				first, err := response.Events.Next()
				if err != nil || first.Data != "first" {
					t.Fatalf("first SSE event: %v %v", first, err)
				}
				go func() { _, err := response.Events.Next(); result <- err }()
			} else {
				response, err := client.Do(context.Background(), Request{Method: "GET", URL: "http://stream.phantom.invalid/"})
				if err != nil {
					t.Fatal(err)
				}
				go func() { _, err := response.Body.ReadAll(101); result <- err }()
			}
			callerDNSWait(t, stream.entered)
			close(stream.release)
			if err := <-result; !errors.Is(err, original) {
				t.Fatalf("stream lost exact cause: %v", err)
			}
			if err := client.Close(); err != nil {
				t.Fatalf("reported stream cause was duplicated in cleanup: %v", err)
			}
		})
	}
}

func TestNativeTCPConnectorShutdownTimeoutKeepsActiveBodyUsable(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "body")
	}))
	defer peer.Close()
	defer once.Do(func() { close(release) })
	client := hookClient(t, Config{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}})
	response, err := client.Do(context.Background(), Request{Method: "GET", URL: peer.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	err = client.Shutdown(ctx)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("active body was not retained: %v", err)
	}
	once.Do(func() { close(release) })
	body, err := response.Body.ReadAll(5)
	if err != nil || string(body) != "body" {
		t.Fatalf("shutdown timeout invalidated active body: %q %v", body, err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestNativeTCPConnectorUnsupportedRoutesFailBeforeDial(t *testing.T) {
	path := "unused.sock"
	for _, config := range []Config{
		{Protocol: "h3"},
		{Protocol: "h1", Proxy: "http://127.0.0.1:9"},
		{Protocol: "h1", Network: &NetworkOptions{UnixSocket: &path}},
		{Protocol: "h1", Network: &NetworkOptions{LocalAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}},
	} {
		var calls atomic.Int32
		config.Profile = profile
		config.DialContext = func(context.Context, string, string) (net.Conn, error) {
			calls.Add(1)
			return nil, errors.New("unexpected dial")
		}
		client, err := New(config)
		if err == nil {
			_, err = client.Do(context.Background(), Request{Method: "GET", URL: "https://route.phantom.invalid/"})
			_ = client.Close()
		}
		if err == nil || calls.Load() != 0 {
			t.Fatalf("unsupported route admitted DialContext: calls=%d error=%v", calls.Load(), err)
		}
	}
}

func TestNativeTCPConnectorRetainsTLSIdentityPinsAndH2Sibling(t *testing.T) {
	entered, stopped := make(chan struct{}), make(chan struct{})
	var connection atomic.Uint64
	peer := networkTLSPeer(t, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.ServerName != networkHost || r.ProtoMajor != 2 {
			t.Error("connector bypassed TLS identity or HTTP/2")
		}
		id, _ := r.Context().Value(networkConnectionKey{}).(uint64)
		if previous := connection.Load(); previous != 0 && previous != id {
			t.Error("sibling moved to another HTTP/2 connection")
		}
		connection.Store(id)
		if r.URL.Path == "/hold" {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			close(entered)
			<-r.Context().Done()
			close(stopped)
			return
		}
		_, _ = io.WriteString(w, "origin")
	}))
	certificate, err := x509.ParseCertificate(peer.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	var dials atomic.Int32
	client := hookClient(t, Config{Protocol: "h2", AdditionalRootsDER: [][]byte{certificate.Raw}, ServerSPKIPins: [][32]byte{sha256.Sum256(certificate.RawSubjectPublicKeyInfo)}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, peer.Listener.Addr().String())
	}})
	_, port, _ := net.SplitHostPort(peer.Listener.Addr().String())
	url := "https://" + networkHost + ":" + port
	response, err := client.Do(context.Background(), Request{Method: "GET", URL: url + "/hold"})
	if err != nil {
		t.Fatal(err)
	}
	callerDNSWait(t, entered)
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	callerDNSWait(t, stopped)
	if err := dnsRequest(t, client, context.Background(), url+"/healthy"); err != nil {
		t.Fatal(err)
	}
	if dials.Load() != 1 {
		t.Fatalf("cancelling one H2 body closed its pooled connection: %d", dials.Load())
	}
}

type delayedCloseTCP struct {
	net.Conn
	entered, release, exited chan struct{}
	once                     sync.Once
}

func (c *delayedCloseTCP) Close() error {
	c.once.Do(func() { close(c.entered); <-c.release; _ = c.Conn.Close(); close(c.exited) })
	return nil
}

func TestNativeTCPConnectorShutdownRetainsLateDialAndActualClose(t *testing.T) {
	entered, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var releaseOnce, closeOnce sync.Once
	a, b := net.Pipe()
	defer b.Close()
	stream := &delayedCloseTCP{Conn: a, entered: make(chan struct{}), release: make(chan struct{}), exited: make(chan struct{})}
	client := hookClient(t, Config{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(entered)
		<-ctx.Done()
		close(cancelled)
		<-release
		return stream, nil
	}})
	defer func() { releaseOnce.Do(func() { close(release) }); closeOnce.Do(func() { close(stream.release) }) }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := client.Do(ctx, Request{Method: "GET", URL: "http://late.phantom.invalid/"})
		result <- err
	}()
	callerDNSWait(t, entered)
	cancel()
	callerDNSWait(t, cancelled)
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	bounded, cancelWait := context.WithTimeout(context.Background(), 20*time.Millisecond)
	err := client.Shutdown(bounded)
	cancelWait()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shutdown abandoned a live DialContext: %v", err)
	}
	releaseOnce.Do(func() { close(release) })
	callerDNSWait(t, stream.entered)
	bounded, cancelWait = context.WithTimeout(context.Background(), 20*time.Millisecond)
	err = client.Shutdown(bounded)
	cancelWait()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shutdown abandoned actual Close: %v", err)
	}
	closeOnce.Do(func() { close(stream.release) })
	bounded, cancelWait = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelWait()
	if err := client.Shutdown(bounded); err != nil {
		t.Fatal(err)
	}
	callerDNSWait(t, stream.exited)
}

func TestNativeTCPConnectorErrorsRemainOriginalAcrossOpeningAPIs(t *testing.T) {
	original := errors.New("private opening error")
	client := hookClient(t, Config{DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, original }})
	_, err := client.Do(context.Background(), Request{Method: "GET", URL: "http://caller.phantom.invalid/"})
	if !errors.Is(err, original) {
		t.Fatalf("request cause: %v", err)
	}
	_, err = client.Events(context.Background(), Request{Method: "GET", URL: "http://caller.phantom.invalid/"}, nil)
	if !errors.Is(err, original) {
		t.Fatalf("raw SSE cause: %v", err)
	}
	zero := uint64(0)
	_, err = client.EventSource(context.Background(), "http://caller.phantom.invalid/", EventSourceOptions{Protocol: "h1", MaxReconnects: &zero})
	if !errors.Is(err, original) {
		t.Fatalf("source cause: %v", err)
	}
	_, err = client.WebSocket(context.Background(), "ws://caller.phantom.invalid/", WebSocketOptions{})
	if !errors.Is(err, original) {
		t.Fatalf("WebSocket cause: %v", err)
	}
}

func TestNativeTCPConnectorForkHasIndependentPoolsAndShutdown(t *testing.T) {
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "origin") }))
	defer peer.Close()
	var dials atomic.Int32
	client := hookClient(t, Config{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, peer.Listener.Addr().String())
	}})
	fork, err := client.Fork(SessionSharing{})
	if err != nil {
		t.Fatal(err)
	}
	defer fork.Close()
	for _, owner := range []*Client{client, fork} {
		if err := dnsRequest(t, owner, context.Background(), peer.URL); err != nil {
			t.Fatal(err)
		}
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := dnsRequest(t, fork, context.Background(), peer.URL); err != nil {
		t.Fatal(err)
	}
	if dials.Load() != 2 {
		t.Fatalf("fork shared or lost a pool: %d", dials.Load())
	}
}

func TestNativeTCPConnectorCancelledQueuedDialDoesNotInventCallbackFailure(t *testing.T) {
	var calls atomic.Int32
	client := hookClient(t, Config{DialContext: func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("callback must not be entered")
	}})
	owner := client.tcpConnector
	owner.mu.Lock()
	var unlock sync.Once
	defer unlock.Do(owner.mu.Unlock)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := client.Do(ctx, Request{Method: "GET", URL: "http://queued.phantom.invalid/"})
		result <- err
	}()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	isActive := func() bool {
		var reply native.Reply
		if err := native.TCPControl(owner.id, 2, 1, &reply); err != nil {
			t.Fatal(err)
		}
		if err := nativeRecordError(reply.Error); err != nil {
			t.Fatal(err)
		}
		return reply.Operation == 1
	}
	// The first native dial is queued while this test owns host dispatch.
	for !isActive() {
		select {
		case <-deadline.C:
			t.Fatal("native dial was not admitted")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	// The Go wait can return before the native task processes cancellation.
	for isActive() {
		select {
		case <-deadline.C:
			t.Fatal("native dial did not process cancellation")
		case <-time.After(time.Millisecond):
		}
	}
	unlock.Do(owner.mu.Unlock)
	if err := client.Close(); err != nil {
		t.Fatalf("undelivered callback invented a cleanup failure: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("cancelled queued dial entered caller code")
	}
}
