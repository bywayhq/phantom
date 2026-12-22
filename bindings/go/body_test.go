package phantom

import (
	"bytes"
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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
	for _, size := range []int{4096, 4097, maxChunk, maxChunk + 1} {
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
