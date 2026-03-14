package magicsock

import (
	"net"
	"net/netip"
	"time"

	"github.com/mct-joken/mct/pkg/disco"
	"github.com/mct-joken/mct/pkg/key"
	"github.com/mct-joken/mct/pkg/stun"
)

// discoState holds the Disco NAT traversal state for a Conn.
type discoState struct {
	discoPrivate key.DiscoPrivate
	discoPublic  key.DiscoPublic
	logf         func(format string, args ...any)
}

// handleDiscoPacket processes an incoming Disco message received from
// a direct UDP address. Returns true if the packet was a Disco message
// (and thus should NOT be forwarded to wireguard-go).
func (c *Conn) handleDiscoPacket(data []byte, src netip.AddrPort) bool {
	if !disco.IsDisco(data) {
		return false
	}

	if c.discoState == nil {
		return true // Disco not configured, discard.
	}

	msg, senderDisco, err := disco.Open(data, c.discoState.discoPrivate)
	if err != nil {
		c.logf("magicsock: disco: failed to open from %s: %v", src, err)
		return true
	}

	c.handleDiscoMessage(msg, senderDisco, src, false)
	return true
}

// handleDiscoDERPPacket processes an incoming Disco message received via DERP.
// Returns true if the packet was a Disco message.
func (c *Conn) handleDiscoDERPPacket(data []byte, senderNode key.NodePublic, regionID int) bool {
	if !disco.IsDisco(data) {
		return false
	}

	if c.discoState == nil {
		return true
	}

	msg, senderDisco, err := disco.Open(data, c.discoState.discoPrivate)
	if err != nil {
		c.logf("magicsock: disco: failed to open from DERP region %d: %v", regionID, err)
		return true
	}

	c.handleDiscoMessage(msg, senderDisco, netip.AddrPort{}, true)
	return true
}

// handleDiscoMessage dispatches a decrypted Disco message.
func (c *Conn) handleDiscoMessage(msg disco.Message, senderDisco key.DiscoPublic, src netip.AddrPort, viaDERP bool) {
	switch m := msg.(type) {
	case disco.Ping:
		c.handlePing(m, senderDisco, src, viaDERP)
	case disco.Pong:
		c.handlePong(m, senderDisco, src)
	case disco.CallMeMaybe:
		c.handleCallMeMaybe(m, senderDisco)
	}
}

// handlePing responds to an incoming Disco Ping with a Pong.
func (c *Conn) handlePing(m disco.Ping, senderDisco key.DiscoPublic, src netip.AddrPort, viaDERP bool) {
	// Look up the peer by disco key.
	pi, ok := c.peerMap.ByDiscoKey(senderDisco)
	if !ok {
		c.logf("magicsock: disco: ping from unknown disco key %s", senderDisco.Hex()[:16])
		return
	}

	ep := pi.Endpoint
	ep.NoteRecv()

	c.logf("magicsock: disco: rx ping tx=%x from %s (viaDERP=%v, src=%s)",
		m.TxID[:4], senderDisco.Hex()[:16], viaDERP, src)

	// If we received the ping via direct UDP, note this address.
	if !viaDERP && src.IsValid() {
		ep.NoteEndpointAddr(src)
		// Also update the peerMap IP:Port index.
		c.peerMap.SetPeerIPPort(src, pi)
	}

	// Send a Pong back. The Pong includes the source address we observed
	// for the sender — this tells them their external address.
	pong := disco.Pong{
		TxID: m.TxID,
		Src:  src,
	}

	if viaDERP {
		// Reply via DERP.
		c.sendDiscoViaDERP(ep, pong)
	} else if src.IsValid() {
		// Reply via direct UDP.
		c.sendDiscoUDP(src, ep, pong)
	}
}

// handlePong processes an incoming Disco Pong.
func (c *Conn) handlePong(m disco.Pong, senderDisco key.DiscoPublic, src netip.AddrPort) {
	pi, ok := c.peerMap.ByDiscoKey(senderDisco)
	if !ok {
		c.logf("magicsock: disco: pong from unknown disco key %s", senderDisco.Hex()[:16])
		return
	}

	ep := pi.Endpoint
	ep.NoteRecv()

	// The Pong's Src tells us which of our addresses the peer saw.
	// The actual source of the pong tells us the peer's address.
	latency := ep.NotePongFrom(src, m.TxID)

	c.logf("magicsock: disco: rx pong tx=%x from %s, latency=%v, observed=%s, bestAddr=%s",
		m.TxID[:4], senderDisco.Hex()[:16], latency, m.Src, ep.bestAddr)

	// Update the peerMap with the now-known IP:Port.
	if src.IsValid() {
		c.peerMap.SetPeerIPPort(src, pi)
	}
}

// handleCallMeMaybe processes an incoming CallMeMaybe (always via DERP).
// It records the peer's candidate addresses and sends Disco Pings to all of them.
func (c *Conn) handleCallMeMaybe(m disco.CallMeMaybe, senderDisco key.DiscoPublic) {
	pi, ok := c.peerMap.ByDiscoKey(senderDisco)
	if !ok {
		c.logf("magicsock: disco: callmemaybe from unknown disco key %s", senderDisco.Hex()[:16])
		return
	}

	ep := pi.Endpoint
	ep.NoteRecv()

	c.logf("magicsock: disco: rx CallMeMaybe from %s with %d addrs",
		senderDisco.Hex()[:16], len(m.MyAddrs))

	// Record all candidate addresses.
	for _, addr := range m.MyAddrs {
		ep.NoteEndpointAddr(addr)
	}

	// Send a Disco Ping to every candidate address.
	c.sendPingsToAllCandidates(ep)
}

// --- Sending Disco messages ---

// sendDiscoUDP sends a sealed Disco message to a peer via direct UDP.
func (c *Conn) sendDiscoUDP(dst netip.AddrPort, ep *Endpoint, msg disco.Message) {
	if c.discoState == nil {
		return
	}

	wire, err := disco.Seal(msg, c.discoState.discoPrivate, c.discoState.discoPublic, ep.discoKey)
	if err != nil {
		c.logf("magicsock: disco: seal failed: %v", err)
		return
	}

	c.mu.Lock()
	pc := c.pconn4
	if dst.Addr().Is6() {
		pc = c.pconn6
	}
	c.mu.Unlock()

	if pc == nil {
		return
	}

	udpAddr := net.UDPAddrFromAddrPort(dst)
	if _, err := pc.WriteTo(wire, udpAddr); err != nil {
		c.logf("magicsock: disco: send UDP to %s failed: %v", dst, err)
	}
}

// sendDiscoViaDERP sends a sealed Disco message to a peer via DERP relay.
func (c *Conn) sendDiscoViaDERP(ep *Endpoint, msg disco.Message) {
	if c.discoState == nil || c.derpState == nil {
		return
	}
	if ep.derpRegion <= 0 || ep.nodeKey.IsZero() {
		return
	}

	wire, err := disco.Seal(msg, c.discoState.discoPrivate, c.discoState.discoPublic, ep.discoKey)
	if err != nil {
		c.logf("magicsock: disco: seal failed: %v", err)
		return
	}

	if err := c.derpState.SendDERP(ep.derpRegion, ep.nodeKey, wire); err != nil {
		c.logf("magicsock: disco: send DERP region %d failed: %v", ep.derpRegion, err)
	}
}

// sendPingsToAllCandidates sends a Disco Ping to every known candidate
// address for the given endpoint.
func (c *Conn) sendPingsToAllCandidates(ep *Endpoint) {
	addrs := ep.CandidateAddrs()
	for _, addr := range addrs {
		txID := disco.NewTxID()
		ep.AddSentPing(txID, addr, pingDiscovery)

		ping := disco.Ping{TxID: txID}
		c.sendDiscoUDP(addr, ep, ping)

		c.logf("magicsock: disco: tx ping tx=%x to %s", txID[:4], addr)
	}
}

// initiateDiscoTraversal starts the NAT traversal process for a peer.
// It gathers local candidate addresses, sends a CallMeMaybe via DERP,
// and marks the traversal as started.
func (c *Conn) initiateDiscoTraversal(ep *Endpoint) {
	if c.discoState == nil || c.derpState == nil {
		return
	}
	if ep.discoKey.IsZero() {
		return
	}
	if ep.derpRegion <= 0 {
		return
	}

	ep.MarkDiscoStarted()

	// Gather local candidate addresses (local IPs + STUN reflexive addresses).
	candidates := c.gatherCandidates()

	c.logf("magicsock: disco: initiating traversal to %s via DERP region %d with %d candidates",
		ep.discoKey.Hex()[:16], ep.derpRegion, len(candidates))

	// Send CallMeMaybe via DERP.
	cmm := disco.CallMeMaybe{
		MyAddrs: candidates,
	}
	c.sendDiscoViaDERP(ep, cmm)
}

// gatherCandidates collects all candidate addresses for this node:
// local interface addresses + STUN reflexive addresses.
func (c *Conn) gatherCandidates() []netip.AddrPort {
	c.mu.Lock()
	port := c.port
	c.mu.Unlock()

	// Get local interface addresses.
	candidates := stun.GetLocalEndpoints(port)

	// Try STUN to discover reflexive addresses.
	// This is best-effort — if it fails we just use local addresses.
	c.mu.Lock()
	pc := c.pconn4
	c.mu.Unlock()

	if pc != nil {
		reflexive := stun.GatherEndpoints(pc)
		candidates = append(candidates, reflexive...)
	}

	// Deduplicate.
	seen := make(map[netip.AddrPort]bool)
	var deduped []netip.AddrPort
	for _, c := range candidates {
		if !seen[c] {
			seen[c] = true
			deduped = append(deduped, c)
		}
	}
	return deduped
}

// maybeInitiateDisco checks if we should start a Disco traversal for a peer
// and initiates it if needed. Called from Send() when we have no direct path.
func (c *Conn) maybeInitiateDisco(ep *Endpoint) {
	if ep.NeedsDisco() {
		go c.initiateDiscoTraversal(ep)
	}
}

// heartbeatDisco sends a heartbeat ping to re-probe the path quality
// if the bestAddr trust is about to expire.
func (c *Conn) heartbeatDisco(ep *Endpoint) {
	if c.discoState == nil || ep.discoKey.IsZero() {
		return
	}

	ep.mu.Lock()
	ba := ep.bestAddr
	bav := ep.bestAddrValid
	at := ep.bestAddrAt
	ep.mu.Unlock()

	if !bav || !ba.IsValid() {
		return
	}

	// Re-probe if we're within 3 seconds of trust expiry.
	if time.Since(at) > bestAddrTrustDuration-3*time.Second {
		txID := disco.NewTxID()
		ep.AddSentPing(txID, ba, pingHeartbeat)
		c.sendDiscoUDP(ba, ep, disco.Ping{TxID: txID})
		c.logf("magicsock: disco: heartbeat ping tx=%x to %s", txID[:4], ba)
	}
}
