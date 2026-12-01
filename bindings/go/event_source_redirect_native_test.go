package phantom

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEventSourceRedirectOverrideRunsEachHopPerGETAndStripsSecrets(t *testing.T) {
	type observed struct{ path, secret, id string }
	requests := make(chan observed, 6)
	var generations, inherited atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- observed{r.URL.Path, r.Header.Get("X-Secret"), r.Header.Get("Last-Event-ID")}
		if generations.Add(1) == 2 {
			w.WriteHeader(204)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "id: retained\nretry: 0\ndata: event\n\n")
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- observed{r.URL.Path, r.Header.Get("X-Secret"), r.Header.Get("Last-Event-ID")}
		location := "/middle"
		if r.URL.Path == "/middle" {
			location = target.URL + "/stream"
		}
		w.Header().Set("Location", location)
		w.WriteHeader(302)
	}))
	defer origin.Close()
	client := hookClient(t, Config{RedirectPolicy: RedirectPolicy{MaximumHops: 2, Callback: func(context.Context, RedirectAttempt) (RedirectDecision, error) {
		inherited.Add(1)
		return RedirectReject, nil
	}}})
	var order []string
	var hops []uint64
	source, err := client.EventSource(context.Background(), origin.URL+"/start", EventSourceOptions{Protocol: "h1",
		Headers:      []SSEHeader{SSEField(Header{Name: "X-Secret", Value: []byte("private")}), LastEventID("Last-Event-ID")},
		RequestHooks: RequestHooks{OnRequest: func(context.Context, RequestHookContext) error { order = append(order, "request"); return nil }},
		HeaderHooks:  []HeaderHook{func(context.Context, *HeaderHookContext) error { order = append(order, "header"); return nil }},
		RedirectPolicy: &RedirectPolicy{MaximumHops: 2, CredentialHeaders: []string{"x-secret"}, Callback: func(ctx context.Context, attempt RedirectAttempt) (RedirectDecision, error) {
			if ctx.Err() != nil || attempt.Method != "GET" || attempt.NextMethod != "GET" || attempt.Status != 302 {
				return 0, errors.New("invalid source redirect proposal")
			}
			hops = append(hops, attempt.Hop)
			order = append(order, "redirect")
			return RedirectFollow, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if event, err := source.Next(context.Background()); err != nil || event.ID != "retained" {
		t.Fatalf("initial event: %+v %v", event, err)
	}
	if _, err := source.Next(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("terminal: %v", err)
	}
	if err := source.CloseContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if inherited.Load() != 0 || !reflect.DeepEqual(hops, []uint64{1, 2, 1, 2}) || !reflect.DeepEqual(order, []string{"request", "header", "redirect", "redirect", "request", "header", "redirect", "redirect"}) {
		t.Fatalf("inherited=%d hops=%v order=%v", inherited.Load(), hops, order)
	}
	for index := range 6 {
		got := <-requests
		wantSecret := "private"
		if index%3 == 2 {
			wantSecret = ""
		}
		wantID := ""
		if index >= 3 {
			wantID = "retained"
		}
		if got.secret != wantSecret || got.id != wantID {
			t.Fatalf("request %d (%s): secret=%q id=%q", index, got.path, got.secret, got.id)
		}
	}
}

func TestEventSourceStaticRedirectOverrideDoesNotAllocateHookOwner(t *testing.T) {
	var callbacks, targets atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { targets.Add(1); w.WriteHeader(204) }))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", target.URL)
		w.WriteHeader(302)
	}))
	defer origin.Close()
	client := hookClient(t, Config{RedirectPolicy: RedirectPolicy{MaximumHops: 1, Callback: func(context.Context, RedirectAttempt) (RedirectDecision, error) {
		callbacks.Add(1)
		return RedirectReject, nil
	}}})
	if _, err := client.EventSource(context.Background(), origin.URL, EventSourceOptions{Protocol: "h1", RedirectPolicy: &RedirectPolicy{}}); kind(err) != "sse_unexpected_status" {
		t.Fatalf("disabled redirect: %v", err)
	}
	source, err := client.EventSource(context.Background(), origin.URL, EventSourceOptions{Protocol: "h1", RedirectPolicy: &RedirectPolicy{MaximumHops: 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if source.hooks != nil || targets.Load() != 1 || callbacks.Load() != 0 {
		t.Fatalf("static override: owner=%v targets=%d callbacks=%d", source.hooks != nil, targets.Load(), callbacks.Load())
	}
}

func TestEventSourceRedirectFailureRetainsOriginalAndErrorObserverCause(t *testing.T) {
	var redirects, targets atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targets.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "retry: 0\ndata: event\n\n")
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", target.URL)
		w.WriteHeader(302)
	}))
	defer origin.Close()
	primary, secondary := errors.New("redirect cause"), errors.New("observer cause")
	client := hookClient(t, Config{})
	source, err := client.EventSource(context.Background(), origin.URL, EventSourceOptions{Protocol: "h1",
		RedirectPolicy: &RedirectPolicy{MaximumHops: 1, Callback: func(context.Context, RedirectAttempt) (RedirectDecision, error) {
			if redirects.Add(1) == 2 {
				return 0, primary
			}
			return RedirectFollow, nil
		}},
		RequestHooks: RequestHooks{OnError: func(_ context.Context, info RequestErrorHookContext) error {
			if !errors.Is(info.Error(), primary) {
				return errors.New("redirect cause missing from observer")
			}
			return secondary
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if _, err := source.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Next(context.Background()); !errors.Is(err, primary) || !errors.Is(err, secondary) {
		t.Fatalf("terminal causes: %v", err)
	}
	if _, err := source.Next(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("repeat: %v", err)
	}
	if targets.Load() != 1 || redirects.Load() != 2 {
		t.Fatalf("targets=%d callbacks=%d", targets.Load(), redirects.Load())
	}
	if err := source.CloseContext(context.Background()); err != nil {
		t.Fatalf("observed cause reported twice: %v", err)
	}
}

func TestEventSourceRedirectCancelledNextRetainsGETAndCloseWaitsForHost(t *testing.T) {
	var calls atomic.Int32
	entered := make(chan context.Context, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	addresses := make(chan string, 5)
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addresses <- r.RemoteAddr
		switch r.URL.Path {
		case "/start":
			w.Header().Set("Location", "/stream")
			w.WriteHeader(302)
		case "/sibling":
			_, _ = io.WriteString(w, "healthy")
		default:
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "retry: 0\ndata: event\n\n")
		}
	}))
	peer.EnableHTTP2 = true
	peer.StartTLS()
	defer peer.Close()
	client := hookClient(t, Config{Protocol: "h2", AdditionalRootsDER: [][]byte{peer.Certificate().Raw}})
	cause := errors.New("late redirect cleanup")
	source, err := client.EventSource(context.Background(), peer.URL+"/start", EventSourceOptions{Protocol: "h2", RedirectPolicy: &RedirectPolicy{MaximumHops: 1, Callback: func(ctx context.Context, _ RedirectAttempt) (RedirectDecision, error) {
		if calls.Add(1) == 2 {
			entered <- ctx
			<-release
			return 0, cause
		}
		return RedirectFollow, nil
	}}})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if _, err := source.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	read := make(chan error, 1)
	go func() { _, err := source.Next(ctx); read <- err }()
	var callbackContext context.Context
	select {
	case callbackContext = <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("reconnect redirect did not start")
	}
	cancel()
	select {
	case err := <-read:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled Next retained read custody")
	}
	if callbackContext.Err() != nil {
		t.Fatal("cancelled Next cancelled the retained GET")
	}
	response, err := client.Do(context.Background(), Request{Method: "GET", URL: peer.URL + "/sibling"})
	if err != nil {
		t.Fatal(err)
	}
	if body, err := response.Body.ReadAll(32); err != nil || string(body) != "healthy" {
		t.Fatalf("sibling: %q %v", body, err)
	}
	initial := <-addresses
	for range 3 {
		if address := <-addresses; address != initial {
			t.Fatal("sibling and source did not share the HTTP/2 connection")
		}
	}
	bounded, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	if err := source.CloseContext(bounded); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close released active callback: %v", err)
	}
	stop()
	select {
	case <-callbackContext.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("source close did not cancel redirect")
	}
	releaseOnce.Do(func() { close(release) })
	if err := source.CloseContext(context.Background()); !errors.Is(err, cause) {
		t.Fatalf("late callback cause: %v", err)
	}
	if err := source.CloseContext(context.Background()); err != nil {
		t.Fatalf("duplicate cleanup cause: %v", err)
	}
}

func TestEventSourceRedirectGETDeadlinePreventsFollowAndRetainsLateError(t *testing.T) {
	var calls, sends, targets atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targets.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "retry: 0\ndata: event\n\n")
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sends.Add(1)
		w.Header().Set("Location", target.URL)
		w.WriteHeader(302)
	}))
	defer origin.Close()
	client := hookClient(t, Config{})
	maximum := uint64(1)
	cause := errors.New("cleanup after redirect deadline")
	source, err := client.EventSource(context.Background(), origin.URL, EventSourceOptions{Protocol: "h1", MaxReconnects: &maximum,
		Timeouts: Timeouts{Total: LimitTimeout(500 * time.Millisecond)},
		RedirectPolicy: &RedirectPolicy{MaximumHops: 1, Callback: func(ctx context.Context, _ RedirectAttempt) (RedirectDecision, error) {
			if calls.Add(1) == 2 {
				<-ctx.Done()
				return 0, cause
			}
			return RedirectFollow, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if _, err := source.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := source.Next(ctx); kind(err) != "sse_reconnect_limit" {
		t.Fatalf("per-GET deadline: %v", err)
	}
	if calls.Load() != 2 || sends.Load() != 2 || targets.Load() != 1 {
		t.Fatalf("callbacks=%d sends=%d targets=%d", calls.Load(), sends.Load(), targets.Load())
	}
	if err := source.CloseContext(ctx); !errors.Is(err, cause) {
		t.Fatalf("late cleanup cause: %v", err)
	}
}
