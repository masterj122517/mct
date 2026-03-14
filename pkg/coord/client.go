// Package coord — client.go implements the coordination client.
//
// The client:
//   - Registers with the coordination server on startup
//   - Subscribes to network changes via WebSocket
//   - Receives NetworkMap updates and calls a callback to reconfigure the engine
//   - Sends endpoint updates when candidate addresses change
//   - Handles reconnection with exponential backoff
package coord

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"nhooyr.io/websocket"
	"nhooyr.io/websocket/wsjson"

	"github.com/mct-joken/mct/pkg/derp"
	"github.com/mct-joken/mct/pkg/key"
)

// Client is the coordination client that connects to the coordination server.
type Client struct {
	mu     sync.Mutex
	closed bool

	serverURL string // e.g. "http://coord.example.com:8080"
	token     string // auth token
	keys      *key.State
	hostname  string
	os        string
	logf      func(format string, args ...any)

	// Registration state.
	nodeID    string
	networkID string
	virtualIP netip.Prefix

	// Callback for network map updates.
	onNetworkMap func(*NetworkMap)

	// WebSocket state.
	wsConn   *websocket.Conn
	wsCancel context.CancelFunc
	wsDone   chan struct{}
}

// ClientConfig configures the coordination client.
type ClientConfig struct {
	// ServerURL is the coordination server URL (e.g. "http://coord:8080").
	ServerURL string

	// Token is the authentication token.
	Token string

	// Keys is the node's key state (NodePublic, DiscoPublic, etc.).
	Keys *key.State

	// Hostname is this node's hostname.
	Hostname string

	// OS is the operating system name.
	OS string

	// OnNetworkMap is called when a new NetworkMap is received.
	// This should call Engine.Reconfig() to apply the changes.
	OnNetworkMap func(*NetworkMap)

	// Logf is the logging function.
	Logf func(format string, args ...any)
}

// NewClient creates a new coordination client.
func NewClient(cfg ClientConfig) *Client {
	logf := cfg.Logf
	if logf == nil {
		logf = log.Printf
	}
	return &Client{
		serverURL:    strings.TrimRight(cfg.ServerURL, "/"),
		token:        cfg.Token,
		keys:         cfg.Keys,
		hostname:     cfg.Hostname,
		os:           cfg.OS,
		onNetworkMap: cfg.OnNetworkMap,
		logf:         logf,
		wsDone:       make(chan struct{}),
	}
}

// Register registers this node with the coordination server.
// Returns the assigned virtual IP and network ID.
func (c *Client) Register(ctx context.Context, endpoints []netip.AddrPort, derpRegion int, networkID string) (*NodeRegistrationResponse, error) {
	reg := NodeRegistration{
		NodeKey:    c.keys.NodePublic,
		DiscoKey:   c.keys.DiscoPublic,
		Endpoints:  endpoints,
		DERPRegion: derpRegion,
		OS:         c.os,
		Hostname:   c.hostname,
		NetworkID:  networkID,
		Token:      c.token,
	}

	body, err := json.Marshal(reg)
	if err != nil {
		return nil, fmt.Errorf("coord client: marshal registration: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.serverURL+"/api/v1/register", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("coord client: create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("coord client: register: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("coord client: register: HTTP %d: %s", resp.StatusCode, string(respBody))
	}

	var regResp NodeRegistrationResponse
	if err := json.NewDecoder(resp.Body).Decode(&regResp); err != nil {
		return nil, fmt.Errorf("coord client: decode response: %w", err)
	}

	c.mu.Lock()
	c.nodeID = regResp.NodeID
	c.networkID = regResp.NetworkID
	c.virtualIP = regResp.VirtualIP
	c.mu.Unlock()

	c.logf("coord client: registered as %s, IP %s, network %s",
		regResp.NodeID, regResp.VirtualIP.Addr(), regResp.NetworkID)

	return &regResp, nil
}

// StartSync starts the WebSocket sync connection to receive real-time updates.
// It runs in the background and calls OnNetworkMap when updates arrive.
// Call Close() to stop.
func (c *Client) StartSync(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return fmt.Errorf("coord client: closed")
	}
	c.mu.Unlock()

	go c.syncLoop(ctx)
	return nil
}

// syncLoop maintains the WebSocket connection with reconnection.
func (c *Client) syncLoop(ctx context.Context) {
	defer close(c.wsDone)

	backoff := 1 * time.Second
	maxBackoff := 30 * time.Second

	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()

		err := c.runSyncConnection(ctx)
		if err == nil {
			return // Clean shutdown.
		}

		select {
		case <-ctx.Done():
			return
		default:
		}

		c.logf("coord client: sync connection lost: %v, reconnecting in %v", err, backoff)
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return
		}

		backoff = backoff * 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// runSyncConnection establishes and runs a single WebSocket sync connection.
func (c *Client) runSyncConnection(ctx context.Context) error {
	c.mu.Lock()
	nodeKeyHex := c.keys.NodePublic.Hex()
	c.mu.Unlock()

	// Build WebSocket URL.
	wsURL := c.serverURL + "/api/v1/sync?node_key=" + nodeKeyHex
	if c.token != "" {
		wsURL += "&token=" + c.token
	}

	// Convert http:// to ws://, https:// to wss://.
	wsURL = strings.Replace(wsURL, "http://", "ws://", 1)
	wsURL = strings.Replace(wsURL, "https://", "wss://", 1)

	wsCtx, wsCancel := context.WithCancel(ctx)
	defer wsCancel()

	ws, _, err := websocket.Dial(wsCtx, wsURL, nil)
	if err != nil {
		return fmt.Errorf("websocket dial: %w", err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")

	c.mu.Lock()
	c.wsConn = ws
	c.wsCancel = wsCancel
	c.mu.Unlock()

	c.logf("coord client: WebSocket connected to %s", c.serverURL)

	// Read messages.
	for {
		var msg SyncMessage
		err := wsjson.Read(wsCtx, ws, &msg)
		if err != nil {
			c.mu.Lock()
			c.wsConn = nil
			c.wsCancel = nil
			c.mu.Unlock()
			return fmt.Errorf("websocket read: %w", err)
		}

		c.handleSyncMessage(msg)
	}
}

// handleSyncMessage processes a sync message from the server.
func (c *Client) handleSyncMessage(msg SyncMessage) {
	switch msg.Type {
	case SyncFull, SyncUpdate:
		if msg.NetworkMap != nil && c.onNetworkMap != nil {
			c.logf("coord client: received %s network map (%d peers)",
				msg.Type, len(msg.NetworkMap.Peers))
			c.onNetworkMap(msg.NetworkMap)
		}

	case SyncPeerJoined:
		if msg.PeerJoined != nil {
			c.logf("coord client: peer joined: %s (%s)",
				msg.PeerJoined.Hostname, msg.PeerJoined.NodeKey.Hex()[:16])
			// Request a full update by triggering the callback with nil —
			// the engine should handle this as a "re-fetch" signal.
			// Or better: build a partial NetworkMap and let the callback handle it.
			// For simplicity, we'll request a full map on peer join.
			c.requestFullMap()
		}

	case SyncPeerLeft:
		if msg.PeerLeft != nil {
			c.logf("coord client: peer left: %s", msg.PeerLeft.Hex()[:16])
			c.requestFullMap()
		}

	case SyncDERPMapUpdate:
		if msg.DERPMap != nil {
			c.logf("coord client: DERP map updated (%d regions)", len(msg.DERPMap.Regions))
			// Wrap in a NetworkMap with just the DERP map.
			if c.onNetworkMap != nil {
				c.mu.Lock()
				vip := c.virtualIP
				c.mu.Unlock()
				c.onNetworkMap(&NetworkMap{
					NodeIP:  vip,
					DERPMap: msg.DERPMap,
				})
			}
		}
	}
}

// requestFullMap is a placeholder — in a full implementation the client
// would request a fresh NetworkMap from the server. For now, peer_joined
// and peer_left trigger a full map re-push from the server side via the
// broadcast mechanism.
func (c *Client) requestFullMap() {
	// The server already pushes full updates on join/leave.
	// This is a no-op for now.
}

// UpdateEndpoints sends updated candidate endpoints to the server.
func (c *Client) UpdateEndpoints(endpoints []netip.AddrPort) {
	c.mu.Lock()
	ws := c.wsConn
	ctx := context.Background()
	c.mu.Unlock()

	if ws == nil {
		return
	}

	update := NodeUpdate{
		Endpoints: endpoints,
	}
	writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := wsjson.Write(writeCtx, ws, update); err != nil {
		c.logf("coord client: update endpoints: %v", err)
	}
}

// UpdateDERPRegion sends an updated DERP region to the server.
func (c *Client) UpdateDERPRegion(region int) {
	c.mu.Lock()
	ws := c.wsConn
	ctx := context.Background()
	c.mu.Unlock()

	if ws == nil {
		return
	}

	update := NodeUpdate{
		DERPRegion: region,
	}
	writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := wsjson.Write(writeCtx, ws, update); err != nil {
		c.logf("coord client: update DERP region: %v", err)
	}
}

// NotifyOffline sends an offline notification to the server (graceful shutdown).
func (c *Client) NotifyOffline() {
	c.mu.Lock()
	ws := c.wsConn
	c.mu.Unlock()

	if ws == nil {
		return
	}

	update := NodeUpdate{
		Offline: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := wsjson.Write(ctx, ws, update); err != nil {
		c.logf("coord client: notify offline: %v", err)
	}
}

// VirtualIP returns the assigned virtual IP.
func (c *Client) VirtualIP() netip.Prefix {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.virtualIP
}

// NetworkID returns the network ID.
func (c *Client) NetworkID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.networkID
}

// NodeID returns the server-assigned node ID.
func (c *Client) NodeID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nodeID
}

// FetchDERPMap fetches the current DERP map from the server.
func (c *Client) FetchDERPMap(ctx context.Context) (*DERPMapResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.serverURL+"/api/v1/derp-map", nil)
	if err != nil {
		return nil, fmt.Errorf("coord client: create request: %w", err)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("coord client: fetch DERP map: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("coord client: fetch DERP map: HTTP %d: %s", resp.StatusCode, string(respBody))
	}

	var dm DERPMapResponse
	if err := json.NewDecoder(resp.Body).Decode(&dm); err != nil {
		return nil, fmt.Errorf("coord client: decode DERP map: %w", err)
	}
	return &dm, nil
}

// DERPMapResponse is the DERP map response from the server (same shape as derp.DERPMap).
type DERPMapResponse = derp.DERPMap

// Close shuts down the client, closing the WebSocket connection.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	ws := c.wsConn
	cancel := c.wsCancel
	c.mu.Unlock()

	// Send offline notification.
	c.NotifyOffline()

	if cancel != nil {
		cancel()
	}
	if ws != nil {
		ws.Close(websocket.StatusNormalClosure, "shutting down")
	}

	// Wait for sync loop to finish.
	select {
	case <-c.wsDone:
	case <-time.After(3 * time.Second):
	}

	c.logf("coord client: closed")
	return nil
}
