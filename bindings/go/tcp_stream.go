package phantom

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

type tcpIO struct {
	ticket, kind uint64
	maximum      int
	bytes        []byte
}
type tcpConnection struct {
	owner       *tcpConnector
	id          uint64
	connection  net.Conn
	read, write chan tcpIO
	closing     chan struct{}
	settled     chan struct{}
	transferred chan struct{}
	registered  atomic.Bool
	closeOnce   sync.Once
	workers     sync.WaitGroup
}

func newTCPConnection(owner *tcpConnector, id uint64, connection net.Conn) *tcpConnection {
	result := &tcpConnection{owner: owner, id: id, connection: connection, read: make(chan tcpIO, 1), write: make(chan tcpIO, 1), closing: make(chan struct{}), settled: make(chan struct{}), transferred: make(chan struct{})}
	result.workers.Add(2)
	go result.reader()
	go result.writer()
	return result
}
func (c *tcpConnection) submit(operation tcpIO) error {
	channel := c.write
	if operation.kind == 3 {
		channel = c.read
	}
	select {
	case <-c.closing:
		return nil
	default:
	}
	select {
	case channel <- operation:
		return nil
	case <-c.closing:
		return nil
	default:
		return &Error{Kind: "native_abi"}
	}
}
func (c *tcpConnection) close() {
	c.closeOnce.Do(func() {
		close(c.closing)
		go func() {
			failure := tcpClose(c.connection)
			c.workers.Wait()
			<-c.transferred
			if c.registered.Load() {
				if _, err := c.owner.control(4, c.id); err != nil {
					failure = errors.Join(failure, err)
				}
			}
			c.owner.mu.Lock()
			c.owner.retain(failure)
			delete(c.owner.connections, c.id)
			c.owner.mu.Unlock()
			close(c.settled)
			c.owner.wakeAfterFailure()
		}()
	})
}
func (c *tcpConnection) completed(operation tcpIO, count int, bytes []byte, failure error, eof, unsupported bool) {
	if failure != nil && tcpExpectedClosed(failure) {
		select {
		case <-c.closing:
			return
		default:
		}
	}
	outcome := uint64(0)
	if failure != nil {
		outcome = 1
		if operation.kind == 3 {
			outcome = 2
		}
		if unsupported {
			outcome = 2
		}
	} else if eof {
		outcome = 1
	}
	_, err := c.owner.reply(c.id, operation.ticket, operation.kind, outcome, count, bytes, failure)
	if err != nil {
		c.owner.fail(err)
	}
}
func (c *tcpConnection) reader() {
	defer c.workers.Done()
	var buffer [maxChunk]byte
	for {
		select {
		case <-c.closing:
			return
		case operation := <-c.read:
			select {
			case <-c.closing:
				return
			default:
			}
			count, err := tcpRead(c.connection, buffer[:operation.maximum])
			eof := err == io.EOF
			if eof {
				err = nil
			}
			c.completed(operation, count, buffer[:count], err, eof, false)
		}
	}
}
func (c *tcpConnection) writer() {
	defer c.workers.Done()
	for {
		select {
		case <-c.closing:
			return
		case operation := <-c.write:
			select {
			case <-c.closing:
				return
			default:
			}
			if operation.kind == 5 {
				err := tcpCloseWrite(c.connection)
				c.completed(operation, 0, nil, err, false, errors.Is(err, errors.ErrUnsupported))
			} else {
				count, err := tcpWrite(c.connection, operation.bytes)
				c.completed(operation, count, nil, err, false, false)
			}
		}
	}
}

func tcpPanic(value any) error {
	cause, _ := value.(error)
	return &Error{Kind: "tcp_callback_panic", cause: cause}
}
func tcpRead(reader io.Reader, buffer []byte) (count int, err error) {
	defer func() {
		if value := recover(); value != nil {
			count = 0
			err = tcpPanic(value)
		}
	}()
	for range 100 {
		count, err = reader.Read(buffer)
		if count < 0 || count > len(buffer) {
			return 0, &Error{Kind: "invalid_tcp_read_count", cause: err}
		}
		if count != 0 || err != nil {
			return count, err
		}
	}
	return 0, io.ErrNoProgress
}
func tcpWrite(writer io.Writer, buffer []byte) (count int, err error) {
	defer func() {
		if value := recover(); value != nil {
			err = tcpPanic(value)
		}
	}()
	stalled := 0
	for count < len(buffer) {
		written, failure := writer.Write(buffer[count:])
		if written < 0 || written > len(buffer)-count {
			return count, &Error{Kind: "invalid_tcp_write_count", cause: failure}
		}
		count += written
		if failure != nil {
			return count, failure
		}
		if written == 0 {
			stalled++
			if stalled == 100 {
				return count, io.ErrNoProgress
			}
		} else {
			stalled = 0
		}
	}
	return count, nil
}

func tcpExpectedClosed(err error) bool {
	for err != nil {
		if err == net.ErrClosed {
			return true
		}
		// A joined close error may include an unrelated late failure.
		wrapped, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = wrapped.Unwrap()
	}
	return false
}
func tcpClose(connection net.Conn) (err error) {
	defer func() {
		if value := recover(); value != nil {
			err = tcpPanic(value)
		}
	}()
	return connection.Close()
}
func tcpCloseWrite(connection net.Conn) (err error) {
	defer func() {
		if value := recover(); value != nil {
			err = tcpPanic(value)
		}
	}()
	if closer, ok := connection.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	return errors.ErrUnsupported
}
