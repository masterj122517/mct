// Package derphttp provides HTTP transport for DERP connections.
//
// A Client dials a DERP server via HTTP upgrade (GET /derp, Upgrade: DERP),
// creates a derp.Client over the resulting connection, and provides
// automatic reconnection with exponential backoff.
package derphttp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mct-joken/mct/pkg/derp"
	"github.com/mct-joken/mct/pkg/key"
)

// Client is a DERP-over-HTTP client that manages the connection lifecycle
// including HTTP upgrade, DERP handshake, and automatic reconnection.
type Client struct {
	privateKey key.NodePrivate
	serverURL  string // e.g. "https://derp1.example.com/derp"
	regionID   int

	logf func(format string, args ...any)

	mu        sync.Mutex
	closed    bool
	client    *derp.Client // nil when not connected
	conn      net.Conn     // underlying TCP/TLS conn
	preferred bool
}

// NewClient creates a new DERP HTTP client for the given server URL.
// The URL should be like "https://derp1.example.com" (the /derp path is added automatically).
func NewClient(priv key.NodePrivate, serverURL string, regionID int, logf func(format string, args ...any)) *Client {
	if logf == nil {
		logf = log.Printf
	}
	// Ensure URL doesn't have trailing slash.
	serverURL = strings.TrimRight(serverURL, "/")
	return &Client{
		privateKey: priv,
		serverURL:  serverURL,
		regionID:   regionID,
		logf:       logf,
	}
}

// RegionID returns the DERP region ID this client connects to.
func (c *Client) RegionID() int {
	return c.regionID
}

// ServerURL returns the server URL.
func (c *Client) ServerURL() string {
	return c.serverURL
}

// Connect establishes the HTTP-upgraded DERP connection.
// If already connected, returns nil.
func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("derphttp: client closed")
	}
	if c.client != nil {
		c.mu.Unlock()
		return nil // already connected
	}
	c.mu.Unlock()

	dc, nc, err := c.dial(ctx)
	if err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		dc.Close()
		nc.Close()
		return errors.New("derphttp: client closed during connect")
	}
	c.client = dc
	c.conn = nc

	// Send NotePreferred if we have a preference.
	if c.preferred {
		go dc.NotePreferred(true)
	}

	return nil
}

// dial performs the HTTP upgrade and DERP handshake.
func (c *Client) dial(ctx context.Context) (*derp.Client, net.Conn, error) {
	u, err := url.Parse(c.serverURL + "/derp")
	if err != nil {
		return nil, nil, fmt.Errorf("derphttp: parse url: %w", err)
	}

	// Determine the host:port to dial.
	host := u.Hostname()
	port := u.Port()
	useTLS := u.Scheme == "https"
	if port == "" {
		if useTLS {
			port = "443"
		} else {
			port = "80"
		}
	}

	// Dial TCP.
	var dialer net.Dialer
	nc, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, nil, fmt.Errorf("derphttp: dial %s: %w", host, err)
	}

	// Wrap with TLS if needed.
	if useTLS {
		tlsConn := tls.Client(nc, &tls.Config{
			ServerName: host,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			nc.Close()
			return nil, nil, fmt.Errorf("derphttp: tls handshake: %w", err)
		}
		nc = tlsConn
	}

	// Send HTTP upgrade request.
	req := "GET " + u.RequestURI() + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: DERP\r\n" +
		"\r\n"
	if _, err := io.WriteString(nc, req); err != nil {
		nc.Close()
		return nil, nil, fmt.Errorf("derphttp: write upgrade: %w", err)
	}

	// Read HTTP response.
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		nc.Close()
		return nil, nil, fmt.Errorf("derphttp: read upgrade response: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body.Close()
		nc.Close()
		return nil, nil, fmt.Errorf("derphttp: unexpected status %d", resp.StatusCode)
	}

	// The connection is now upgraded. The bufio.Reader may have buffered
	// data from the DERP server, so we need to use a conn that reads from
	// the bufio.Reader first, then falls through to the underlying conn.
	brConn := newBufioConn(nc, br)

	// Create the DERP client (performs DERP handshake).
	dc, err := derp.NewClient(brConn, c.privateKey, c.logf)
	if err != nil {
		nc.Close()
		return nil, nil, fmt.Errorf("derphttp: derp handshake: %w", err)
	}

	c.logf("derphttp: connected to region %d (%s)", c.regionID, c.serverURL)
	return dc, nc, nil
}

// Send sends a packet to dst via the DERP server.
// Automatically connects if not already connected.
func (c *Client) Send(dst key.NodePublic, data []byte) error {
	dc, err := c.getClient()
	if err != nil {
		return err
	}
	return dc.Send(dst, data)
}

// Recv reads the next message from the DERP server.
// Automatically connects if not already connected.
func (c *Client) Recv() (derp.RecvMessage, error) {
	dc, err := c.getClient()
	if err != nil {
		return nil, err
	}
	return dc.Recv()
}

// NotePreferred tells the server whether this is our home DERP.
func (c *Client) NotePreferred(preferred bool) error {
	c.mu.Lock()
	c.preferred = preferred
	dc := c.client
	c.mu.Unlock()

	if dc != nil {
		return dc.NotePreferred(preferred)
	}
	return nil // will be sent on next connect
}

// Close closes the DERP client and underlying connection.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	c.closeLocked()
	return nil
}

// closeLocked closes the current connection without marking the client as permanently closed.
// Caller must hold c.mu.
func (c *Client) closeLocked() {
	if c.client != nil {
		c.client.Close()
		c.client = nil
	}
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
}

// getClient returns the current derp.Client, connecting if necessary.
func (c *Client) getClient() (*derp.Client, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errors.New("derphttp: client closed")
	}
	dc := c.client
	c.mu.Unlock()

	if dc != nil {
		return dc, nil
	}

	// Need to connect.
	if err := c.Connect(context.Background()); err != nil {
		return nil, err
	}

	c.mu.Lock()
	dc = c.client
	c.mu.Unlock()
	if dc == nil {
		return nil, errors.New("derphttp: connect succeeded but no client")
	}
	return dc, nil
}

// Reconnect closes the current connection and reconnects.
// Uses exponential backoff on repeated failures.
func (c *Client) Reconnect(ctx context.Context) error {
	c.mu.Lock()
	c.closeLocked()
	c.mu.Unlock()

	return c.connectWithBackoff(ctx)
}

// connectWithBackoff attempts to connect with exponential backoff.
func (c *Client) connectWithBackoff(ctx context.Context) error {
	backoff := 1 * time.Second
	maxBackoff := 30 * time.Second

	for {
		err := c.Connect(ctx)
		if err == nil {
			return nil
		}

		c.logf("derphttp: connect failed (retry in %v): %v", backoff, err)

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// IsConnected reports whether the client is currently connected.
func (c *Client) IsConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client != nil && !c.closed
}

// --- bufioConn wraps a net.Conn with a bufio.Reader for the read side ---

type bufioConn struct {
	net.Conn
	br *bufio.Reader
}

func newBufioConn(c net.Conn, br *bufio.Reader) net.Conn {
	return &bufioConn{Conn: c, br: br}
}

func (c *bufioConn) Read(b []byte) (int, error) {
	return c.br.Read(b)
}
