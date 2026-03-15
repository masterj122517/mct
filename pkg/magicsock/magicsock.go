// Package magicsock implements a conn.Bind for wireguard-go that multiplexes
// direct UDP connections with DERP relay fallback and Disco NAT traversal.
//
// Phase 1: Direct UDP only.
// Phase 2: DERP relay fallback when no direct path exists.
// Phase 3: Disco NAT traversal to establish direct paths through NATs.
package magicsock

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/mct-joken/mct/pkg/derp"
	"github.com/mct-joken/mct/pkg/disco"
	"github.com/mct-joken/mct/pkg/key"
)

// Conn implements conn.Bind. It multiplexes WireGuard traffic across
// direct UDP paths and DERP relay connections, with Disco NAT traversal
// to discover direct paths through NATs.
type Conn struct {
	mu      sync.Mutex
	closed  bool
	opened  bool
	port    uint16
	pconn4  net.PacketConn // IPv4 UDP socket
	pconn6  net.PacketConn // IPv6 UDP socket (may be nil)
	peerMap *peerMap
	logf    func(format string, args ...any)

	// DERP state (Phase 2).
	derpState *derpState

	// Disco state (Phase 3).
	discoState *discoState
}

// Options configures a new Conn.
type Options struct {
	// Port is the preferred local UDP port. 0 means let the OS pick.
	Port uint16

	// PrivateKey is this node's private key (needed for DERP handshake).
	// If zero, DERP is disabled.
	PrivateKey key.NodePrivate

	// DiscoPrivate is this node's Disco private key (for NaCl box).
	// If zero, Disco is disabled.
	DiscoPrivate key.DiscoPrivate

	// DiscoPublic is this node's Disco public key.
	DiscoPublic key.DiscoPublic

	// DERPMap is the initial DERP server map. Nil means no DERP.
	DERPMap *derp.DERPMap

	// HomeRegion is the preferred DERP region for this node.
	HomeRegion int

	// Logf is the logging function. Uses log.Printf if nil.
	Logf func(format string, args ...any)
}

// NewConn creates a new Magicsock connection.
func NewConn(opts Options) *Conn {
	logf := opts.Logf
	if logf == nil {
		logf = log.Printf
	}
	c := &Conn{
		port:    opts.Port,
		peerMap: newPeerMap(),
		logf:    logf,
	}

	// Initialize DERP state if we have a private key.
	if !opts.PrivateKey.IsZero() {
		c.derpState = newDerpState(opts.PrivateKey, logf)
		if opts.DERPMap != nil {
			c.derpState.SetDERPMap(opts.DERPMap)
		}
		if opts.HomeRegion > 0 {
			c.derpState.SetHomeRegion(opts.HomeRegion)
		}
	}

	// Initialize Disco state if we have disco keys.
	if !opts.DiscoPrivate.IsZero() && !opts.DiscoPublic.IsZero() {
		c.discoState = &discoState{
			discoPrivate: opts.DiscoPrivate,
			discoPublic:  opts.DiscoPublic,
			logf:         logf,
		}
	}

	return c
}

// SetDERPMap updates the DERP map. Can be called at any time.
func (c *Conn) SetDERPMap(dm *derp.DERPMap) {
	if c.derpState != nil {
		c.derpState.SetDERPMap(dm)
	}
}

// SetHomeRegion updates the home DERP region.
func (c *Conn) SetHomeRegion(regionID int) {
	if c.derpState != nil {
		c.derpState.SetHomeRegion(regionID)
	}
}

// --- conn.Bind interface implementation ---

// Open opens the UDP sockets and returns receive functions.
// wireguard-go calls this to start receiving packets.
func (c *Conn) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil, 0, errors.New("magicsock: closed")
	}

	// Already open — just return the existing receive functions.
	// wireguard-go calls Open() again when IpcSet updates listen_port,
	// but we've already bound the socket, so just hand back what we have.
	if c.opened {
		var fns []conn.ReceiveFunc
		fns = append(fns, c.makeReceiveFunc(c.pconn4))
		if c.pconn6 != nil {
			fns = append(fns, c.makeReceiveFunc(c.pconn6))
		}
		if c.derpState != nil {
			fns = append(fns, c.makeDERPReceiveFunc())
		}
		return fns, c.port, nil
	}

	// Close existing sockets if re-opening.
	c.closeSocketsLocked()
	if port == 0 {
		port = c.port
	}
	// Open IPv4 UDP socket.
	pc4, actualPort, err := listenUDP("udp4", port)
	if err != nil {
		return nil, 0, fmt.Errorf("magicsock: listen udp4: %w", err)
	}
	c.pconn4 = pc4
	// Try IPv6 (best effort — may fail on some systems).
	pc6, _, err := listenUDP("udp6", actualPort)
	if err != nil {
		c.logf("magicsock: no IPv6 support: %v", err)
	} else {
		c.pconn6 = pc6
	}
	c.port = actualPort
	c.opened = true

	// Build receive functions — wireguard-go will run each in its own goroutine.
	var fns []conn.ReceiveFunc
	fns = append(fns, c.makeReceiveFunc(c.pconn4))
	if c.pconn6 != nil {
		fns = append(fns, c.makeReceiveFunc(c.pconn6))
	}
	// Add DERP receive function if DERP is configured.
	if c.derpState != nil {
		fns = append(fns, c.makeDERPReceiveFunc())
	}
	discoStatus := "disabled"
	if c.discoState != nil {
		discoStatus = "enabled"
	}
	c.logf("magicsock: listening on :%d (DERP %s, Disco %s)", actualPort, c.derpStatus(), discoStatus)
	return fns, actualPort, nil
}

// Close closes all sockets and shuts down the Conn.
func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	c.opened = false
	c.closeSocketsLocked()
	if c.derpState != nil {
		c.derpState.Close()
	}
	c.logf("magicsock: closed")
	return nil
}

// SetMark sets the SO_MARK on sockets (Linux fwmark for policy routing).
func (c *Conn) SetMark(mark uint32) error {
	// Not implemented yet.
	return nil
}

// Send sends encrypted WireGuard packets to the given endpoint.
// Path selection logic (Phase 3):
//  1. Has valid bestAddr → direct UDP
//  2. Has configured dst → direct UDP
//  3. No direct path → DERP relay + trigger Disco NAT traversal
func (c *Conn) Send(bufs [][]byte, ep conn.Endpoint) error {
	msEp, ok := ep.(*Endpoint)
	if !ok {
		return fmt.Errorf("magicsock: unexpected endpoint type %T", ep)
	}

	// Phase 3: Check bestAddr first.
	if bestAddr, ok := msEp.BestAddr(); ok {
		// Send heartbeat pings to keep the path alive.
		go c.heartbeatDisco(msEp)
		return c.sendUDP(bufs, bestAddr)
	}

	// Try configured direct address.
	dst := msEp.dst
	if dst.IsValid() {
		return c.sendUDP(bufs, dst)
	}

	// No direct address — try DERP relay + initiate Disco traversal.
	if c.derpState != nil && msEp.derpRegion > 0 && !msEp.nodeKey.IsZero() {
		// Trigger Disco NAT traversal in the background.
		c.maybeInitiateDisco(msEp)
		return c.sendDERP(bufs, msEp)
	}

	return errors.New("magicsock: endpoint has no destination and no DERP region")
}

// sendUDP sends packets via direct UDP.
func (c *Conn) sendUDP(bufs [][]byte, dst netip.AddrPort) error {
	c.mu.Lock()
	pc := c.pconn4
	if dst.Addr().Is6() {
		pc = c.pconn6
	}
	c.mu.Unlock()

	if pc == nil {
		return errors.New("magicsock: no socket available")
	}

	udpAddr := net.UDPAddrFromAddrPort(dst)
	for _, buf := range bufs {
		_, err := pc.WriteTo(buf, udpAddr)
		if err != nil {
			return fmt.Errorf("magicsock: send: %w", err)
		}
	}
	return nil
}

// sendDERP sends packets via DERP relay.
func (c *Conn) sendDERP(bufs [][]byte, ep *Endpoint) error {
	for _, buf := range bufs {
		if err := c.derpState.SendDERP(ep.derpRegion, ep.nodeKey, buf); err != nil {
			return fmt.Errorf("magicsock: send derp: %w", err)
		}
	}
	return nil
}

// ParseEndpoint parses a string endpoint. Supports:
//   - "1.2.3.4:51820" (direct UDP)
//   - "derp-N" (DERP region N, used internally)
func (c *Conn) ParseEndpoint(s string) (conn.Endpoint, error) {
	// Try parsing as a regular IP:Port first.
	ap, err := netip.ParseAddrPort(s)
	if err == nil {
		return &Endpoint{dst: ap}, nil
	}

	// Not a valid IP:Port — return a minimal endpoint.
	// In Phase 2+, wireguard-go calls ParseEndpoint with the string from
	// IPC config. Since we set endpoint= in UAPI, this should always be
	// a valid address or a DERP marker.
	return &Endpoint{}, fmt.Errorf("magicsock: parse endpoint %q: %w", s, err)
}

// BatchSize returns the ideal number of packets per batch.
func (c *Conn) BatchSize() int {
	// Single packet at a time.
	return 1
}

// SetPeerDERPRegion sets the DERP region for a peer, enabling DERP-only routing.
// This is used when the peer has no known direct address.
func (c *Conn) SetPeerDERPRegion(nodeKey key.NodePublic, regionID int) {
	ep := &Endpoint{
		nodeKey:    nodeKey,
		derpRegion: regionID,
	}
	c.peerMap.SetPeer(nodeKey, ep)
}

// SetPeerDiscoKey sets the Disco public key for a peer.
// This is required for Disco NAT traversal to work.
func (c *Conn) SetPeerDiscoKey(nodeKey key.NodePublic, discoKey key.DiscoPublic) {
	pi, ok := c.peerMap.ByNodeKey(nodeKey)
	if !ok {
		return
	}
	pi.Endpoint.discoKey = discoKey
	// Re-register with the disco key index.
	c.peerMap.SetPeer(nodeKey, pi.Endpoint)
}

// SetPeerDERPAndDisco sets both the DERP region and Disco key for a peer.
func (c *Conn) SetPeerDERPAndDisco(nodeKey key.NodePublic, regionID int, discoKey key.DiscoPublic) {
	ep := &Endpoint{
		nodeKey:    nodeKey,
		derpRegion: regionID,
		discoKey:   discoKey,
	}
	c.peerMap.SetPeer(nodeKey, ep)
}

// --- internal ---

func (c *Conn) closeSocketsLocked() {
	if c.pconn4 != nil {
		c.pconn4.Close()
		c.pconn4 = nil
	}
	if c.pconn6 != nil {
		c.pconn6.Close()
		c.pconn6 = nil
	}
}

// makeReceiveFunc creates a conn.ReceiveFunc that reads from a PacketConn.
// It intercepts Disco messages and handles them internally, passing only
// WireGuard packets through to wireguard-go.
func (c *Conn) makeReceiveFunc(pc net.PacketConn) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			// Read one packet at a time.
			// packets[0] is a pre-allocated buffer from wireguard-go.
			n, addr, err := pc.ReadFrom(packets[0])
			if err != nil {
				return 0, err
			}

			// Parse the source address.
			ua, ok := addr.(*net.UDPAddr)
			if !ok {
				return 0, fmt.Errorf("magicsock: unexpected addr type %T", addr)
			}
			src := ua.AddrPort()

			// Phase 3: Check if this is a Disco message.
			if c.handleDiscoPacket(packets[0][:n], src) {
				// Disco message handled internally — read next packet.
				continue
			}

			// Regular WireGuard packet — pass to wireguard-go.
			ep := c.findEndpointForPacket(src)
			sizes[0] = n
			eps[0] = ep
			return 1, nil
		}
	}
}

// makeDERPReceiveFunc creates a conn.ReceiveFunc that reads from DERP.
// It intercepts Disco messages received via DERP.
func (c *Conn) makeDERPReceiveFunc() conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			res, ok := <-c.derpState.derpRecvCh
			if !ok {
				return 0, net.ErrClosed
			}

			// Phase 3: Check if this is a Disco message via DERP.
			if c.handleDiscoDERPPacket(res.data, res.src, res.regionID) {
				continue
			}

			// Regular WireGuard packet via DERP.
			n := copy(packets[0], res.data)
			sizes[0] = n
			eps[0] = &Endpoint{
				nodeKey:          res.src,
				viaDERP:          true,
				derpRegionForSrc: res.regionID,
				derpRegion:       res.regionID,
			}
			return 1, nil
		}
	}
}

// findEndpointForPacket looks up the endpoint for an incoming packet
// based on the source address. Falls back to creating a new endpoint
// if the source is unknown.
func (c *Conn) findEndpointForPacket(src netip.AddrPort) *Endpoint {
	// Try peerMap lookup by IP:Port.
	if pi, ok := c.peerMap.ByIPPort(src); ok {
		pi.Endpoint.NoteRecv()
		return pi.Endpoint
	}

	// Unknown source — create a temporary endpoint.
	return &Endpoint{
		src: src,
		dst: src,
	}
}

// derpStatus returns a human-readable DERP status string.
func (c *Conn) derpStatus() string {
	if c.derpState == nil {
		return "disabled"
	}
	return "enabled"
}

// listenUDP opens a UDP socket on the given network and port.
// Returns the PacketConn and the actual port.
func listenUDP(network string, port uint16) (net.PacketConn, uint16, error) {
	addr := fmt.Sprintf(":%d", port)
	pc, err := net.ListenPacket(network, addr)
	if err != nil {
		return nil, 0, err
	}

	// Get the actual port (if we asked for 0).
	ua := pc.LocalAddr().(*net.UDPAddr)
	return pc, uint16(ua.Port), nil
}

// ensure disco import is used
var _ = disco.IsDisco
