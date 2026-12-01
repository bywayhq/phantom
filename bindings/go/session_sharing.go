package phantom

import "runtime"

// SessionSharing selects live state shared by a fork. Its zero value shares
// nothing. Selecting a category does not enable it when the source disabled it.
type SessionSharing struct {
	Cookies     bool `json:"cookies"`
	DNS         bool `json:"dns"`
	ClientHints bool `json:"client_hints"`
	Discovery   bool `json:"discovery"`
	Tickets     bool `json:"tickets"`
}

// Fork preserves settings and protocol with independent pools, admission and
// shutdown. Selected state shares later changes, expiry and clearing. Unselected
// state and learned proxy authentication start empty. Call Close on the new owner.
// A source released by Shutdown cannot be forked; a concurrent shutdown either
// leaves a registered source available to fork or returns client_closed.
func (c *Client) Fork(sharing SessionSharing) (*Client, error) {
	if c == nil || c.id.Load() == 0 {
		return nil, &Error{Kind: "client_closed"}
	}
	defer runtime.KeepAlive(c)
	var connector *tcpConnector
	var connectorID uint64
	if c.tcpConnector != nil {
		c.tcpConnector.mu.Lock()
		dial := c.tcpConnector.dial
		maximum := c.tcpConnector.maximum
		c.tcpConnector.mu.Unlock()
		if dial == nil {
			return nil, &Error{Kind: "client_closed"}
		}
		var err error
		connector, err = newTCPConnector(dial, maximum)
		if err != nil {
			return nil, err
		}
		connectorID = connector.id
	}
	command := map[string]any{"kind": "fork_client", "client": c.id.Load(), "sharing": sharing}
	if connector != nil {
		command["tcp_connector"] = connectorID
	}
	value, err := dispatch(command, nil)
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
		client.headerHooks = c.headerHooks
		client.requestHooks = c.requestHooks
		client.redirectPolicy = c.redirectPolicy
		client.dnsResolver = c.dnsResolver
	}
	return client, err
}
