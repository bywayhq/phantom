package phantom

import (
	"context"
	"errors"
	"io"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/bywayhq/phantom/bindings/go/internal/native"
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
	owner    *bodyLifetime
	client   *Client
	ctx      context.Context
	stop     func() bool
	read     sync.Mutex
	eof      atomic.Bool
	sizeHint int
}

func newBody(ctx context.Context, client *Client, id uint64, upload *uploadLifetime) *Body {
	owner := &bodyLifetime{id: id, upload: upload}
	body := &Body{owner: owner, client: client, ctx: ctx}
	// The callback retains only the native lifetime, not Body, so collection can
	// release an abandoned body even while a cancellable request context survives.
	if ctx.Done() != nil {
		body.stop = context.AfterFunc(ctx, func() { _ = owner.close() })
	}
	runtime.SetFinalizer(body, func(value *Body) { _ = value.Close() })
	return body
}

// A wire length is only a capacity hint. Keep speculative growth bounded
// and ignore it entirely if the body is decoded.
func (head *Response) bodySizeHint() int {
	if len(head.DecodedContentCodings) == 0 {
		for _, header := range head.Headers {
			if sameHeaderName(header.Name, "content-length") {
				length, err := strconv.ParseUint(string(header.Value), 10, 32)
				if err == nil && length <= 1<<20 {
					return int(length)
				}
				break
			}
		}
	}
	return 0
}

// Read pulls at most 64 KiB; there is no background collector.
func (body *Body) Read(output []byte) (int, error) {
	data, err := body.readInto(output, 0, 0)
	return len(data), err
}

func (body *Body) readInto(output []byte, bufferedCapacity, reserve int) ([]byte, error) {
	if len(output) == 0 && reserve == 0 {
		return nil, nil
	}
	body.read.Lock()
	defer body.read.Unlock()
	if body.eof.Load() {
		return nil, io.EOF
	}
	if err := body.ctx.Err(); err != nil {
		_ = body.Close()
		return nil, body.owner.upload.wrap(err)
	}
	if body.owner.closed.Load() {
		return nil, body.owner.upload.wrap(&Error{Kind: "body_closed"})
	}
	verb, maximum := uint64(1), min(len(output), maxChunk)
	if bufferedCapacity > 0 {
		verb, maximum = 9, min(max(len(output), reserve), bufferedCapacity)
	}
	output = output[:min(len(output), maximum)]
	var count int
	eof := false
	var trailers ResponseTrailers
	submit := func() (uint64, error) {
		return submitOperation(verb, body.owner.id, uint64(maximum), nil)
	}
	err := performOperation(body.ctx, submit, nil, func(event completion) error {
		if (event.kind != 2 && event.kind != 3) || (event.eof && event.readBytes != 0 && bufferedCapacity == 0) {
			return &Error{Kind: "native_abi"}
		}
		eof = event.eof
		trailers = event.trailers
		count = event.readBytes
		if count > maximum {
			return &Error{Kind: "native_abi"}
		}
		if reserve > 0 {
			output = event.initial
		}
		return nil
	}, operationOptions{output: output, reserve: reserve})
	runtime.KeepAlive(body)
	if err != nil {
		if kind := trailerProjectionError(err); kind != nil {
			body.owner.trailers.settle(ResponseTrailers{State: TrailersUnavailable}, kind)
		}
		_ = body.Close()
		return nil, body.owner.upload.wrap(err)
	}
	if eof {
		// Publish only after perform's context and acknowledgement checks succeed.
		body.owner.trailers.settle(trailers, nil)
		body.eof.Store(true)
		// Native EOF retires the body before publishing the completion.
		body.owner.closed.Store(true)
		if err := body.Close(); err != nil {
			return nil, err
		}
		return output[:count], io.EOF
	}
	return output[:count], nil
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
	bufferedCapacity := native.BufferedReadCapacity()
	reserve := min(maximum, body.sizeHint)
	if reserve == 0 {
		result = make([]byte, 0, min(maximum, 4096))
	} else if bufferedCapacity == 0 || reserve <= maxChunk {
		result = make([]byte, 0, min(reserve, maxChunk))
		reserve = 0
	}
	var probe [1]byte
	for {
		remaining := maximum - len(result)
		probing := remaining == 0 || (body.sizeHint > 0 && len(result) == body.sizeHint)
		if reserve == 0 && !probing && len(result) == cap(result) {
			// A full chunk justifies growing to one buffered batch.
			// Avoid allocating a large batch for a short or stalled response.
			growth := max(len(result), maxChunk-len(result))
			if len(result) >= maxChunk {
				growth = max(growth, bufferedCapacity-len(result))
			}
			capacity := len(result) + min(remaining, growth)
			// Require a full chunk before reserving more from a peer hint.
			if body.sizeHint > len(result) && (body.sizeHint <= maxChunk || len(result) >= maxChunk) {
				capacity = body.sizeHint
			}
			next := make([]byte, len(result), min(maximum, capacity))
			copy(next, result)
			result = next
		}
		output := result[len(result):min(maximum, cap(result))]
		batch := bufferedCapacity
		if probing {
			// A single excess byte settles the limit. Do not await more frames or trailers.
			output = probe[:]
			batch = 0
		}
		data, err := body.readInto(output, batch, reserve)
		n := len(data)
		if n > remaining {
			return nil, &Error{Kind: "response_body_limit"}
		}
		if reserve != 0 {
			result = data
			reserve = 0
		} else if probing {
			result = append(result, data...)
		} else {
			result = result[:len(result)+n]
		}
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
	if body.stop != nil {
		body.stop()
	}
	runtime.SetFinalizer(body, nil)
	err := body.owner.close()
	runtime.KeepAlive(body.client)
	return err
}
