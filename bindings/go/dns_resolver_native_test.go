package phantom

import (
	"context"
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
)

func callerDNS(t *testing.T, lookup DNSLookup, options DNSResolverOptions) *DNSResolver {
	t.Helper()
	resolver, err := NewDNSResolver(lookup, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := resolver.CloseContext(ctx); err != nil {
			t.Error(err)
		}
	})
	return resolver
}

func callerDNSWait(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("DNS callback did not reach its explicit barrier")
	}
}

func TestNativeCallerDNSAnswersOwnAddressesAndPreserveKinds(t *testing.T) {
	addresses := []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1")}
	answer, err := PositiveDNSAnswer(addresses, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	addresses[0] = netip.MustParseAddr("::1")
	if len(answer.addresses) != 3 || answer.addresses[0].Family != 6 || answer.addresses[0].Bytes != netip.MustParseAddr("::ffff:127.0.0.1").As16() || answer.addresses[1] != answer.addresses[2] {
		t.Fatal("answer lost ordered mapped or duplicate addresses")
	}
	for _, input := range [][]netip.Addr{nil, {{}}, {netip.MustParseAddr("fe80::1%lo")}, make([]netip.Addr, 1025)} {
		if _, err := PositiveDNSAnswer(input, 0); err == nil {
			t.Fatal("invalid answer accepted")
		}
	}
	if _, err := PositiveDNSAnswer(addresses, -1); kind(err) != "invalid_dns_lifetime" {
		t.Fatalf("negative lifetime: %v", err)
	}
	zero := time.Duration(0)
	for _, kind := range []DNSNegativeKind{DNSNXDomain, DNSNoData} {
		missing, err := NegativeDNSAnswer(kind, nil)
		if err != nil || missing.hasTTL || missing.kind != uint64(kind) {
			t.Fatalf("missing negative TTL: %+v %v", missing, err)
		}
		expired, err := NegativeDNSAnswer(kind, &zero)
		if err != nil || !expired.hasTTL || expired.ttl != 0 {
			t.Fatalf("zero negative TTL: %+v %v", expired, err)
		}
	}
}

func TestNativeCallerDNSPreservesTLSIdentityAcrossIndependentOwners(t *testing.T) {
	var calls atomic.Int32
	answer, err := PositiveDNSAnswer([]netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	resolver := callerDNS(t, func(_ context.Context, host string) (DNSAnswer, error) {
		if host != networkHost {
			t.Errorf("lookup changed logical hostname: %s", host)
		}
		calls.Add(1)
		return answer, nil
	}, DNSResolverOptions{})
	peer := networkTLSPeer(t, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil || host != networkHost || r.TLS == nil || r.TLS.ServerName != networkHost || r.ProtoMajor != 2 {
			t.Error("custom DNS changed SNI, logical authority or HTTP/2")
		}
		_, _ = io.WriteString(w, "origin")
	}))
	_, port, err := net.SplitHostPort(peer.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := hookClient(t, Config{Profile: profile, Protocol: "h2", AdditionalRootsDER: [][]byte{peer.TLS.Certificates[0].Certificate[0]}, Network: &NetworkOptions{DNS: resolver}})
	request := func(owner *Client) {
		t.Helper()
		if err := dnsRequest(t, owner, context.Background(), "https://"+networkHost+":"+port+"/"); err != nil {
			t.Fatal(err)
		}
	}
	request(client)
	shared, err := client.Fork(SessionSharing{DNS: true})
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()
	key := [32]byte{4}
	snapshot, err := client.ExportSession(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := client.RestoreSession(context.Background(), snapshot, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	request(shared)
	request(restored)
	descendant, err := shared.Fork(SessionSharing{})
	if err != nil {
		t.Fatal(err)
	}
	defer descendant.Close()
	request(descendant)
	if calls.Load() != 3 {
		t.Fatalf("shared DNS cache or restored provider configuration changed: callbacks=%d", calls.Load())
	}
}

func TestNativeCallerDNSZeroAndReusedExpiredAnswerDoNotRefreshTTL(t *testing.T) {
	for _, ttl := range []time.Duration{0, time.Millisecond} {
		t.Run(ttl.String(), func(t *testing.T) {
			answer, err := PositiveDNSAnswer([]netip.Addr{netip.MustParseAddr("127.0.0.1")}, ttl)
			if err != nil {
				t.Fatal(err)
			}
			// The positive-TTL case is deliberately already expired before delivery.
			if ttl != 0 {
				time.Sleep(5 * ttl)
			}
			var calls atomic.Int32
			resolver := callerDNS(t, func(context.Context, string) (DNSAnswer, error) { calls.Add(1); return answer, nil }, DNSResolverOptions{})
			client := dnsClient(t, resolver, false)
			url, _ := dnsOrigin(t)
			for i := 0; i < 2; i++ {
				if err := client.RefreshConnections(context.Background()); err != nil {
					t.Fatal(err)
				}
				if err := dnsRequest(t, client, context.Background(), url); err != nil {
					t.Fatal(err)
				}
			}
			if calls.Load() != 2 {
				t.Fatalf("expired answer acquired a new lifetime: %d", calls.Load())
			}
		})
	}
}

func TestNativeCallerDNSErrorIdentityAcrossOpeningAPIs(t *testing.T) {
	original := errors.New("private resolver failure")
	var calls atomic.Int32
	resolver := callerDNS(t, func(context.Context, string) (DNSAnswer, error) { calls.Add(1); return DNSAnswer{}, original }, DNSResolverOptions{})
	client := dnsClient(t, resolver, false)
	noReconnects := uint64(0)
	for _, api := range []string{"request", "events", "event-source", "websocket"} {
		t.Run(api, func(t *testing.T) {
			var err error
			switch api {
			case "request":
				_, err = client.Do(context.Background(), Request{Method: "GET", URL: "http://failure.phantom.invalid/"})
			case "events":
				_, err = client.Events(context.Background(), Request{Method: "GET", URL: "http://failure.phantom.invalid/"}, nil)
			case "event-source":
				_, err = client.EventSource(context.Background(), "http://failure.phantom.invalid/", EventSourceOptions{Protocol: "h1", MaxReconnects: &noReconnects})
			case "websocket":
				_, err = client.WebSocket(context.Background(), "ws://failure.phantom.invalid/", WebSocketOptions{})
			}
			if !errors.Is(err, original) || strings.Contains(err.Error(), "private resolver failure") {
				t.Fatalf("original cause or redaction lost: %v", err)
			}
		})
	}
	if calls.Load() != 4 {
		t.Fatalf("operational error was cached: %d", calls.Load())
	}
}

func TestNativeCallerDNSObserverPeekDoesNotAcknowledgeCancelledRequest(t *testing.T) {
	original := errors.New("private unreported DNS failure")
	resolver := callerDNS(t, func(context.Context, string) (DNSAnswer, error) { return DNSAnswer{}, original }, DNSResolverOptions{})
	entered := make(chan struct{})
	client := hookClient(t, Config{Network: &NetworkOptions{DNS: resolver}, RequestHooks: RequestHooks{OnError: func(ctx context.Context, value RequestErrorHookContext) error {
		if !errors.Is(value.Error(), original) {
			t.Error("observer lost original cause")
		}
		close(entered)
		<-ctx.Done()
		return nil
	}}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := client.Do(ctx, Request{Method: "GET", URL: "http://unreported.phantom.invalid/"})
		result <- err
	}()
	callerDNSWait(t, entered)
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("caller cancellation lost precedence: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	closeCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if err := resolver.CloseContext(closeCtx); !errors.Is(err, original) || strings.Contains(err.Error(), "private unreported") {
		t.Fatalf("observer acknowledged an error never publicly delivered: %v", err)
	}
	if err := resolver.CloseContext(closeCtx); err != nil {
		t.Fatalf("late error reported twice: %v", err)
	}
}

func TestNativeCallerDNSAdmissionAndCloseWaitForActualCallbackReturn(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	original := errors.New("private late DNS failure")
	var calls atomic.Int32
	resolver := callerDNS(t, func(ctx context.Context, _ string) (DNSAnswer, error) {
		calls.Add(1)
		close(entered)
		<-ctx.Done()
		<-release
		return DNSAnswer{}, original
	}, DNSResolverOptions{LookupTimeout: 100 * time.Millisecond, MaxConcurrent: 1})
	client := dnsClient(t, resolver, true)
	result := make(chan error, 1)
	go func() {
		_, err := client.Do(context.Background(), Request{Method: "GET", URL: "http://first.phantom.invalid/"})
		result <- err
	}()
	callerDNSWait(t, entered)
	if err := <-result; err == nil {
		t.Fatal("callback deadline failed")
	}
	if _, err := client.Do(context.Background(), Request{Method: "GET", URL: "http://second.phantom.invalid/"}); err == nil || calls.Load() != 1 {
		t.Fatalf("admission released before actual callback return: %v callbacks=%d", err, calls.Load())
	}
	short, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := resolver.CloseContext(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close claimed cleanup before actual callback exit: %v", err)
	}
	releaseOnce.Do(func() { close(release) })
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if err := resolver.CloseContext(ctx); !errors.Is(err, original) {
		t.Fatalf("late callback failure lost: %v", err)
	}
}

func TestNativeCallerDNSSavedContextDoesNotRetainCallbackSelfCloseGuard(t *testing.T) {
	var saved context.Context
	answer, err := PositiveDNSAnswer([]netip.Addr{netip.MustParseAddr("127.0.0.1")}, 0)
	if err != nil {
		t.Fatal(err)
	}
	resolver := callerDNS(t, func(ctx context.Context, _ string) (DNSAnswer, error) {
		saved = context.WithoutCancel(ctx)
		return answer, nil
	}, DNSResolverOptions{})
	client := dnsClient(t, resolver, true)
	url, _ := dnsOrigin(t)
	if err := dnsRequest(t, client, context.Background(), url); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(saved, 5*time.Second)
	defer cancel()
	if err := resolver.CloseContext(ctx); err != nil {
		t.Fatalf("completed callback still rejected close: %v", err)
	}
}

func TestNativeCallerDNSEventSourceNextReportsReconnectCauseBeforeACK(t *testing.T) {
	original := errors.New("private reconnect DNS failure")
	answer, err := PositiveDNSAnswer([]netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var failedLookups atomic.Int32
	resolver := callerDNS(t, func(_ context.Context, host string) (DNSAnswer, error) {
		if host == "failure.phantom.invalid" {
			failedLookups.Add(1)
			return DNSAnswer{}, original
		}
		if host != "source.phantom.invalid" {
			t.Errorf("unexpected source hostname: %s", host)
		}
		return answer, nil
	}, DNSResolverOptions{})
	var sends atomic.Int32
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sends.Add(1) == 1 {
			w.Header().Set("Connection", "close")
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "id: retained\nretry: 0\ndata: first\n\n")
			return
		}
		if r.Header.Get("Last-Event-ID") != "retained" {
			t.Error("reconnect lost managed event ID")
		}
		w.Header().Set("Location", "http://failure.phantom.invalid/events")
		w.WriteHeader(http.StatusFound)
	}))
	defer peer.Close()
	_, port, err := net.SplitHostPort(peer.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := hookClient(t, Config{Network: &NetworkOptions{DNS: resolver}, RedirectPolicy: RedirectPolicy{MaximumHops: 1}})
	maximum := uint64(1)
	source, err := client.EventSource(context.Background(), "http://source.phantom.invalid:"+port+"/events", EventSourceOptions{Protocol: "h1", MaxReconnects: &maximum})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if event, err := source.Next(ctx); err != nil || event.Data != "first" || event.ID != "retained" {
		t.Fatalf("initial source event: %+v %v", event, err)
	}
	if _, err := source.Next(ctx); !errors.Is(err, original) || strings.Contains(err.Error(), "private reconnect") {
		t.Fatalf("terminal reconnect lost exact cause before ACK: %v", err)
	}
	if _, err := source.Next(ctx); !errors.Is(err, io.EOF) || sends.Load() != 2 || failedLookups.Load() != 1 {
		t.Fatalf("terminal source repeated work: %v sends=%d lookups=%d", err, sends.Load(), failedLookups.Load())
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := resolver.CloseContext(ctx); err != nil {
		t.Fatalf("publicly observed reconnect cause was reported twice: %v", err)
	}
}
