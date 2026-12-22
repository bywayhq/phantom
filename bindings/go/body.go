package phantom

import (
	"context"
	"errors"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
)

type bodyLifetime struct {
	id       uint64
	closed   atomic.Bool
	upload   *uploadLifetime
	trailers responseTrailersCache
}

func (owner *bodyLifetime) close() error {
	owner.trailers.settle(ResponseTrailers{State: TrailersUnavailable}, nil)
	if owner.closed.Swap(true) {
		return owner.upload.wrap(owner.upload.close())
	}
	err := control("close_body", "body", owner.id)
	return owner.upload.wrap(errors.Join(err, owner.upload.close()))
}

// Body implements io.ReadCloser. Reads are serialized; Close can interrupt a read.
type Body struct {
	owner  *bodyLifetime
	client *Client
	ctx    context.Context
	stop   func() bool
	read   sync.Mutex
	eof    atomic.Bool
}

func newBody(ctx context.Context, client *Client, id uint64, upload *uploadLifetime) *Body {
	owner := &bodyLifetime{id: id, upload: upload}
	body := &Body{owner: owner, client: client, ctx: ctx}
	// The callback retains only the native lifetime, not Body, so collection can
	// release an abandoned body even while a cancellable request context survives.
	body.stop = context.AfterFunc(ctx, func() { _ = owner.close() })
	runtime.SetFinalizer(body, func(value *Body) { _ = value.Close() })
	return body
}

// Read pulls at most 64 KiB; there is no background collector.
func (body *Body) Read(output []byte) (int, error) {
	if len(output) == 0 {
		return 0, nil
	}
	body.read.Lock()
	defer body.read.Unlock()
	if body.eof.Load() {
		return 0, io.EOF
	}
	if err := body.ctx.Err(); err != nil {
		_ = body.Close()
		return 0, body.owner.upload.wrap(err)
	}
	if body.owner.closed.Load() {
		return 0, body.owner.upload.wrap(&Error{Kind: "body_closed"})
	}
	maximum := min(len(output), maxChunk)
	var count int
	eof := false
	var trailers ResponseTrailers
	submit := func() (uint64, error) {
		return submitOperation(1, body.owner.id, uint64(maximum), nil)
	}
	err := performOperation(body.ctx, submit, nil, func(event completion) error {
		if event.kind != 2 && event.kind != 3 {
			return &Error{Kind: "native_abi"}
		}
		eof = event.eof
		trailers = event.trailers
		count = event.readBytes
		return nil
	}, operationOptions{output: output[:maximum]})
	runtime.KeepAlive(body)
	if err != nil {
		if kind := trailerProjectionError(err); kind != nil {
			body.owner.trailers.settle(ResponseTrailers{State: TrailersUnavailable}, kind)
		}
		_ = body.Close()
		return 0, body.owner.upload.wrap(err)
	}
	if eof {
		// Publish only after perform's context and acknowledgement checks succeed.
		body.owner.trailers.settle(trailers, nil)
		body.eof.Store(true)
		if err := body.Close(); err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	return count, nil
}

// ReadAll collects at most maximum bytes and closes the body in all cases.
func (body *Body) ReadAll(maximum int) (result []byte, err error) {
	defer func() {
		closeErr := body.Close()
		if err != nil {
			err = body.owner.upload.wrap(err)
		} else if closeErr != nil {
			result, err = nil, closeErr
		}
	}()
	if maximum < 0 {
		return nil, &Error{Kind: "invalid_body_limit"}
	}
	result = make([]byte, 0, min(maximum, 4096))
	var probe [1]byte
	for {
		remaining := maximum - len(result)
		if remaining > 0 && len(result) == cap(result) {
			growth := min(remaining, max(len(result), maxChunk-len(result)))
			next := make([]byte, len(result), len(result)+growth)
			copy(next, result)
			result = next
		}
		output := result[len(result):cap(result)]
		if remaining == 0 {
			// Distinguish an exact fit from a body that exceeds the limit.
			output = probe[:]
		}
		n, err := body.Read(output)
		if n > remaining {
			return nil, &Error{Kind: "response_body_limit"}
		}
		result = result[:len(result)+n]
		if err == io.EOF {
			if len(result) == 0 {
				return nil, nil
			}
			// Avoid retaining a full read slab after a short final frame.
			if len(result) <= cap(result)/2 {
				compact := make([]byte, len(result))
				copy(compact, result)
				return compact, nil
			}
			return result, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// Close permanently cancels an incomplete body without closing other streams.
func (body *Body) Close() error {
	body.stop()
	runtime.SetFinalizer(body, nil)
	err := body.owner.close()
	runtime.KeepAlive(body.client)
	return err
}
