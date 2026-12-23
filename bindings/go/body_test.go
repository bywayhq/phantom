package phantom

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
)

func TestInvalidCollectionLimitClosesBodyAndAllowsRepeatedClose(t *testing.T) {
	disconnected := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(disconnected)
	}))
	defer server.Close()
	client := newClient(t)
	response, err := client.Do(context.Background(), Request{Method: "GET", URL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if data, err := response.Body.ReadAll(-1); data != nil || kind(err) != "invalid_body_limit" {
		t.Fatalf("invalid collection: %q, %v", data, err)
	}
	if _, err := response.Body.Read(make([]byte, 1)); kind(err) != "body_closed" {
		t.Fatalf("invalid collection left body readable: %v", err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatalf("repeated close: %v", err)
	}
	select {
	case <-disconnected:
	case <-time.After(3 * time.Second):
		t.Fatal("invalid collection did not close the native response")
	}
}

func TestReadAllPreservesBytesAcrossChunksAndChecksExactLimit(t *testing.T) {
	payload := make([]byte, 2*maxChunk+17)
	for i := range payload {
		payload[i] = byte(i)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/empty" {
			_, _ = w.Write(payload)
		}
	}))
	defer server.Close()
	client := newClient(t)
	for _, limit := range []int{0, len(payload) - 1, len(payload), math.MaxInt} {
		response, err := client.Do(context.Background(), NewGetRequest(server.URL))
		if err != nil {
			t.Fatal(err)
		}
		data, err := response.Body.ReadAll(limit)
		if limit < len(payload) {
			if kind(err) != "response_body_limit" || data != nil {
				t.Fatalf("limit %d: len=%d err=%v", limit, len(data), err)
			}
		} else if err != nil || !bytes.Equal(data, payload) {
			t.Fatalf("limit %d: len=%d err=%v", limit, len(data), err)
		}
	}
	empty, err := client.Do(context.Background(), NewGetRequest(server.URL+"/empty"))
	if err != nil {
		t.Fatal(err)
	}
	if data, err := empty.Body.ReadAll(0); err != nil || data != nil {
		t.Fatalf("empty: %q, %v", data, err)
	}
}

func TestReadAllDoesNotRetainAnExtraChunkAtEOF(t *testing.T) {
	client := newClient(t)
	for _, size := range []int{4096, 4097, maxChunk, maxChunk + 1, 2*maxChunk + 1, 4*maxChunk + 1} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(make([]byte, size))
		}))
		defer server.Close()
		response, err := client.Do(context.Background(), NewGetRequest(server.URL))
		if err != nil {
			t.Fatal(err)
		}
		data, err := response.Body.ReadAll(math.MaxInt)
		if err != nil || len(data) != size || cap(data) >= 2*size {
			t.Fatalf("size %d: len=%d cap=%d err=%v", size, len(data), cap(data), err)
		}
	}
}

func TestReadAllTreatsLengthAsAHintAndStillEnforcesTheLimit(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 3*maxChunk+9)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	client := newClient(t)
	for _, tc := range []struct {
		hint, maximum int
	}{
		{len(payload), math.MaxInt},
		{17, math.MaxInt},
		{17, 18},
		{len(payload) + 100, len(payload) - 1},
	} {
		response, err := client.Do(context.Background(), NewGetRequest(server.URL))
		if err != nil {
			t.Fatal(err)
		}
		if response.Body.sizeHint != len(payload) {
			t.Fatalf("lost length hint: %d", response.Body.sizeHint)
		}
		response.Body.sizeHint = tc.hint
		data, err := response.Body.ReadAll(tc.maximum)
		if tc.maximum < len(payload) {
			if kind(err) != "response_body_limit" || data != nil {
				t.Fatalf("limit %d: got %d bytes, %v", tc.maximum, len(data), err)
			}
		} else if err != nil || !bytes.Equal(data, payload) {
			t.Fatalf("hint %d: got %d bytes, %v", tc.hint, len(data), err)
		}
	}
}

func TestBodySizeHintIgnoresLargeAndDecodedWireLengths(t *testing.T) {
	head := Response{Headers: []Header{{Name: "Content-Length", Value: []byte("1048577")}}}
	if head.bodySizeHint() != 0 {
		t.Fatal("large wire length used for speculative buffering")
	}
	head.Headers[0].Value = []byte("2048")
	head.DecodedContentCodings = []string{"gzip"}
	if head.bodySizeHint() != 0 {
		t.Fatal("encoded wire length used for decoded bytes")
	}
}

func TestBufferedReadReturnsMultipleFramesAndTrailersInOneCompletion(t *testing.T) {
	client := newClient(t)
	capacity := native.BufferedReadCapacity()
	if capacity == 0 {
		t.Skip("native library only supports individual frames")
	}
	payload := bytes.Repeat([]byte("abcd"), maxChunk/2+13)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Trailer", "X-Finished")
		for part := 0; part < len(payload); part += maxChunk {
			_, _ = w.Write(payload[part:min(part+maxChunk, len(payload))])
			w.(http.Flusher).Flush()
		}
		w.Header().Set("X-Finished", "yes")
	}))
	defer server.Close()
	response, err := client.Do(context.Background(), NewGetRequest(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	output := make([]byte, len(payload))
	data, err := response.Body.readInto(output, capacity, 0)
	n := len(data)
	if err != io.EOF || !bytes.Equal(output[:n], payload) {
		t.Fatalf("one completion returned %d of %d bytes, %v", n, len(payload), err)
	}
	trailers := responseTrailers(t, response, TrailersComplete)
	if len(trailers) != 1 || !strings.EqualFold(trailers[0].Name, "X-Finished") || string(trailers[0].Value) != "yes" {
		t.Fatalf("lost trailers: %v", trailers)
	}
}

func TestBufferedReadReservesOnlyForUnfinishedBatches(t *testing.T) {
	batch := native.BufferedReadCapacity()
	if batch == 0 {
		t.Skip("native library only supports individual frames")
	}
	payload := bytes.Repeat([]byte("x"), batch+1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/short" {
			_, _ = w.Write(payload[:42])
			return
		}
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	client := newClient(t)
	for _, tc := range []struct {
		path             string
		length, capacity int
		err              error
	}{{"/short", 42, 42, io.EOF}, {"/long", batch, len(payload), nil}} {
		response, err := client.Do(context.Background(), NewGetRequest(server.URL+tc.path))
		if err != nil {
			t.Fatal(err)
		}
		data, err := response.Body.readInto(nil, batch, len(payload))
		_ = response.Body.Close()
		if err != tc.err || cap(data) != tc.capacity || !bytes.Equal(data, payload[:tc.length]) {
			t.Fatalf("%s: length=%d capacity=%d err=%v", tc.path, len(data), cap(data), err)
		}
	}
}

func TestReadAllCancellationDropsBufferedPrefix(t *testing.T) {
	client := newClient(t)
	sent := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1048576")
		_, _ = w.Write([]byte("partial"))
		w.(http.Flusher).Flush()
		close(sent)
		<-r.Context().Done()
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	response, err := client.Do(ctx, NewGetRequest(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	go func() { <-sent; cancel() }()
	data, err := response.Body.ReadAll(1048576)
	if !errors.Is(err, context.Canceled) || data != nil {
		t.Fatalf("canceled read returned %d bytes, %v", len(data), err)
	}
	responseTrailers(t, response, TrailersUnavailable)
}

func TestReadAllRejectsExcessByteWithoutWaitingForTrailers(t *testing.T) {
	client := newClient(t)
	for _, limit := range []int{0, 1, 4096, maxChunk, 256 << 10} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Trailer", "X-Finished")
			if limit > 0 {
				_, _ = w.Write(make([]byte, limit))
				w.(http.Flusher).Flush()
			}
			_, _ = w.Write([]byte("x"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		response, err := client.Do(ctx, NewGetRequest(server.URL))
		if err != nil {
			cancel()
			server.Close()
			t.Fatal(err)
		}
		data, err := response.Body.ReadAll(limit)
		cancel()
		server.Close()
		if kind(err) != "response_body_limit" || data != nil {
			t.Fatalf("limit %d: got %d bytes, %v", limit, len(data), err)
		}
		responseTrailers(t, response, TrailersUnavailable)
	}
}
