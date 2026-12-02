// Package phantom makes HTTP, WebSocket, and server-sent event requests through
// the native Phantom runtime.
//
// Use [NewBrowser] to open a negotiated client with a catalog profile and its
// default request headers. Use [New] with [Config] to choose the protocol,
// request context, or network settings explicitly. A [Client] can serve
// multiple goroutines and reuse connections. Close it when it is no longer needed.
//
// Use [Client.Do] with a [Request] to send ordered headers, including repeated
// names. The returned [Response.Body] implements io.ReadCloser. Keep the context
// valid until the body reaches EOF or is closed.
//
// The Go package builds with cgo disabled. At runtime, Phantom loads a matching
// native library from beside the executable or from the absolute filename in
// PHANTOM_GO_LIBRARY.
package phantom
