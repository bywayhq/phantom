package phantom

import (
	"context"
	"encoding/json"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// Client reuses native connection pools and cookies. It is safe for concurrent use.
type Client struct {
	id             atomic.Uint64
	closing        atomic.Bool
	headerHooks    []HeaderHook
	requestHooks   RequestHooks
	redirectPolicy RedirectPolicy
	dnsResolver    *DNSResolver
	tcpConnector   *tcpConnector
	sourceMu       sync.Mutex
	sourceHooks    map[*eventSourceHooks]struct{}
}

// NewBrowser creates a negotiated client with the recipe's declared default context.
func NewBrowser(selector string) (*Client, error) {
	return NewBrowserWithConfig(selector, Config{})
}

// NewBrowserWithConfig creates a client for the selected recipe using config.
// Leave Profile and ProfileSettings unset. An empty Protocol uses "negotiated"
// and an empty Context uses the recipe's default. Set Context to "raw" to omit
// the template. All other settings follow New.
func NewBrowserWithConfig(selector string, config Config) (*Client, error) {
	if config.Profile != "" || config.ProfileSettings != nil {
		return nil, &Error{Kind: "invalid_profile_selection"}
	}
	profile, err := NewBrowserProfile(selector)
	if err != nil {
		return nil, err
	}
	defer profile.Close()

	return profile.NewClient(config)
}

// NewClient uses the profile's attached template and negotiated protocol by default.
// Set ContextRaw for a profile without a template or to skip the attached one.
// Leave Profile and ProfileSettings unset. Closing p does not affect the client.
func (p *Profile) NewClient(config Config) (*Client, error) {
	if config.Profile != "" || config.ProfileSettings != nil {
		return nil, &Error{Kind: "invalid_profile_selection"}
	}
	if p == nil || p.id.Load() == 0 {
		return nil, &Error{Kind: "profile_closed"}
	}

	config.ProfileSettings = p
	if config.Protocol == "" {
		config.Protocol = "negotiated"
	}
	if config.Context == "" {
		config.Context = ContextProfile
	}
	return New(config)
}

// New creates a client without making a request. It reads proxy environment
// variables only when Config.ProxyFromEnvironment is set.
func New(config Config) (*Client, error) {
	hooks, err := snapshotHeaderHooks(config.HeaderHooks, nil)
	if err != nil {
		return nil, err
	}
	// Keep Go owners alive while the native constructor uses their handle IDs.
	defer runtime.KeepAlive(config.ProfileSettings)
	defer runtime.KeepAlive(config)
	wire, err := configWire(config)
	if err != nil {
		return nil, err
	}
	if err := wire.proxyCapabilities.load(); err != nil {
		return nil, err
	}
	var connector *tcpConnector
	if config.DialContext != nil {
		connector, err = newTCPConnector(config.DialContext, 8)
		if err != nil {
			return nil, err
		}
		wire.TCPConnector = connector.id
	}
	wire.Network = networkWire(config.Network)
	var proxyEnvironment []byte
	if wire.ProxyFromEnvironment {
		proxyEnvironment = snapshotProxyEnvironment()
		defer clear(proxyEnvironment)
	}
	value, err := dispatch(map[string]any{"kind": "new_client", "config": wire}, proxyEnvironment)
	if err != nil {
		if connector != nil {
			connector.beginClose()
		}
		return nil, err
	}
	client, err := clientFromReply(value)
	if err != nil && connector != nil {
		connector.beginClose()
	}
	if err == nil {
		client.tcpConnector = connector
		client.headerHooks = hooks
		client.requestHooks = config.RequestHooks
		client.redirectPolicy = wire.RedirectPolicy
		if config.Network != nil {
			client.dnsResolver, _ = config.Network.DNS.(*DNSResolver)
		}
	}
	return client, err
}

func clientFromReply(value json.RawMessage) (*Client, error) {
	var result struct {
		ID uint64 `json:"id"`
	}
	if json.Unmarshal(value, &result) != nil || result.ID == 0 {
		if result.ID != 0 {
			_ = control("release_client", "client", result.ID)
		}
		return nil, &Error{Kind: "native_abi"}
	}
	client := &Client{}
	client.id.Store(result.ID)
	runtime.SetFinalizer(client, func(owner *Client) {
		if owner.tcpConnector != nil {
			owner.tcpConnector.beginClose()
		}
		if id := owner.id.Swap(0); id != 0 {
			_ = control("release_client", "client", id)
		}
	})
	return client, nil
}

// Shutdown closes admission, then waits for active requests and bodies. A cancelled
// wait leaves admission closed; after closing bodies you can call Shutdown again.
func (c *Client) Shutdown(ctx context.Context) error {
	if ctx == nil {
		return &Error{Kind: "invalid_context"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.tcpConnector != nil {
		if lease, ok := ctx.Value(tcpDialKey{}).(*tcpDialLease); ok && lease.owner == c.tcpConnector.id && lease.active.Load() {
			return &Error{Kind: "tcp_close_from_callback"}
		}
	}
	if c.id.Load() == 0 {
		return c.waitOwnedCleanup(ctx)
	}
	c.closing.Store(true)
	err := perform(ctx, map[string]any{"kind": "shutdown", "client": c.id.Load()}, nil, func(completion) error { return nil })
	if err == nil {
		id := c.id.Swap(0)
		runtime.SetFinalizer(c, nil)
		if id != 0 {
			err = control("release_client", "client", id)
		}
	}
	if err == nil {
		err = c.waitOwnedCleanup(ctx)
	}
	runtime.KeepAlive(c)
	return err
}

func (c *Client) waitOwnedCleanup(ctx context.Context) error {
	if err := c.waitSourceHooks(ctx); err != nil {
		return err
	}
	if c.tcpConnector != nil {
		return c.tcpConnector.close(ctx)
	}
	return nil
}

// Close waits up to five seconds for graceful shutdown. Close response bodies first.
func (c *Client) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.Shutdown(ctx)
}
