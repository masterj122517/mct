package magicsock

import (
	"net/netip"
	"sync"
	"time"

	"github.com/mct-joken/mct/pkg/disco"
	"github.com/mct-joken/mct/pkg/key"
)

// Endpoint implements conn.Endpoint for magicsock.
// It represents the network path to a specific WireGuard peer.
//
// In Phase 1, it wraps a direct UDP address.
// In Phase 2, it incorporates DERP relay info for fallback.
// In Phase 3, it adds Disco state for NAT traversal and path selection.
type Endpoint struct {
	mu sync.Mutex // protects Disco state fields below

	// src is the local source address (populated on receive).
	src netip.AddrPort

	// dst is the remote destination address (for direct UDP sending).
	// In Phase 3, this is the initial/configured address; bestAddr takes priority.
	dst netip.AddrPort

	// nodeKey is the peer's WireGuard public key (used for DERP addressing).
	nodeKey key.NodePublic

	// derpRegion is the peer's home DERP region.
	// 0 means no DERP region known.
	derpRegion int

	// viaDERP indicates this packet was received via DERP rather than direct UDP.
	viaDERP bool

	// derpRegionForSrc is the DERP region the packet came from (when viaDERP is true).
	derpRegionForSrc int

	// --- Phase 3: Disco state ---

	// discoKey is the peer's Disco public key (for NaCl box encryption).
	discoKey key.DiscoPublic

	// bestAddr is the best known direct UDP address to this peer,
	// discovered through the Disco ping/pong exchange.
	bestAddr netip.AddrPort

	// bestAddrValid indicates whether bestAddr is currently trusted.
	// It becomes false after bestAddrTrustExpiry.
	bestAddrValid bool

	// bestAddrAt is when bestAddr was last confirmed.
	bestAddrAt time.Time

	// lastRecv is the last time we received any packet from this peer
	// (WireGuard or Disco, via any path).
	lastRecv time.Time

	// sentPing tracks outstanding Disco pings awaiting Pong responses.
	sentPing map[disco.TxID]sentPingState

	// endpointState tracks the state of each candidate address for this peer.
	endpointState map[netip.AddrPort]*endpointAddrState

	// discoTraversalStarted indicates we've already initiated a Disco traversal.
	discoTraversalStarted bool
}

// bestAddrTrustDuration is how long we trust a bestAddr before re-probing.
const bestAddrTrustDuration = 15 * time.Second

// sentPingState tracks a single outstanding Disco Ping.
type sentPingState struct {
	to      netip.AddrPort // where the ping was sent
	at      time.Time      // when the ping was sent
	purpose pingPurpose    // why the ping was sent
}

// endpointAddrState tracks the state of a single candidate address for a peer.
type endpointAddrState struct {
	// addr is the candidate address.
	addr netip.AddrPort

	// lastPing is when we last sent a Disco Ping to this address.
	lastPing time.Time

	// lastPong is when we last received a Disco Pong from this address.
	lastPong time.Time

	// latency is the round-trip time of the last successful ping/pong.
	latency time.Duration

	// reachable is true if we've ever received a Pong from this address.
	reachable bool
}

// pingPurpose describes why a Disco Ping was sent.
type pingPurpose int

const (
	// pingDiscovery means the ping is part of initial NAT traversal.
	pingDiscovery pingPurpose = iota

	// pingHeartbeat means the ping is a keepalive / path re-check.
	pingHeartbeat
)

// --- conn.Endpoint interface ---

// ClearSrc clears the source address. Called by wireguard-go when
// the source address may have changed (e.g., rebinding).
func (e *Endpoint) ClearSrc() {
	e.src = netip.AddrPort{}
}

// SrcToString returns the local source address as a string.
func (e *Endpoint) SrcToString() string {
	if e.viaDERP {
		return e.fmtDERP(e.derpRegionForSrc)
	}
	if e.src.IsValid() {
		return e.src.String()
	}
	return ""
}

// DstToString returns the destination address as a string.
// Prefers bestAddr if valid, then configured dst, then DERP.
func (e *Endpoint) DstToString() string {
	e.mu.Lock()
	ba := e.bestAddr
	bav := e.bestAddrValid
	e.mu.Unlock()

	if bav && ba.IsValid() {
		return ba.String()
	}
	if e.dst.IsValid() {
		return e.dst.String()
	}
	if e.derpRegion > 0 {
		return e.fmtDERP(e.derpRegion)
	}
	return ""
}

// DstToBytes returns the destination address as bytes,
// used by wireguard-go for mac2 cookie calculations.
func (e *Endpoint) DstToBytes() []byte {
	if e.dst.IsValid() {
		b, _ := e.dst.MarshalBinary()
		return b
	}
	// For DERP-only endpoints, use the node key as a stable identifier.
	return e.nodeKey[:]
}

// DstIP returns the destination IP.
func (e *Endpoint) DstIP() netip.Addr {
	return e.dst.Addr()
}

// SrcIP returns the source IP.
func (e *Endpoint) SrcIP() netip.Addr {
	return e.src.Addr()
}

// DstAddr returns the full destination AddrPort.
// In Phase 3, this returns bestAddr if valid, otherwise the configured dst.
func (e *Endpoint) DstAddr() netip.AddrPort {
	e.mu.Lock()
	ba := e.bestAddr
	bav := e.bestAddrValid
	e.mu.Unlock()

	if bav && ba.IsValid() {
		return ba
	}
	return e.dst
}

// HasDirectAddr reports whether this endpoint has a direct UDP address
// (either configured or discovered via Disco).
func (e *Endpoint) HasDirectAddr() bool {
	e.mu.Lock()
	ba := e.bestAddr
	bav := e.bestAddrValid
	e.mu.Unlock()

	if bav && ba.IsValid() {
		return true
	}
	return e.dst.IsValid()
}

// DERPRegion returns the peer's DERP region (0 if none).
func (e *Endpoint) DERPRegion() int {
	return e.derpRegion
}

// NodeKey returns the peer's WireGuard public key.
func (e *Endpoint) NodeKey() key.NodePublic {
	return e.nodeKey
}

// DiscoKey returns the peer's Disco public key.
func (e *Endpoint) DiscoKey() key.DiscoPublic {
	return e.discoKey
}

// --- Phase 3: Disco state management ---

// BestAddr returns the current best direct address and whether it's valid.
func (e *Endpoint) BestAddr() (netip.AddrPort, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.bestAddrValid && time.Since(e.bestAddrAt) < bestAddrTrustDuration {
		return e.bestAddr, true
	}
	// Trust expired — mark invalid.
	e.bestAddrValid = false
	return netip.AddrPort{}, false
}

// SetBestAddr updates the best direct address for this peer.
func (e *Endpoint) SetBestAddr(addr netip.AddrPort) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bestAddr = addr
	e.bestAddrValid = true
	e.bestAddrAt = time.Now()
}

// NoteRecv records that we received a packet from this peer.
func (e *Endpoint) NoteRecv() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastRecv = time.Now()
}

// AddSentPing records an outstanding Disco Ping.
func (e *Endpoint) AddSentPing(txID disco.TxID, to netip.AddrPort, purpose pingPurpose) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sentPing == nil {
		e.sentPing = make(map[disco.TxID]sentPingState)
	}
	e.sentPing[txID] = sentPingState{
		to:      to,
		at:      time.Now(),
		purpose: purpose,
	}
}

// RemoveSentPing removes and returns a sent ping state by TxID.
// Returns the state and true if found, zero value and false if not.
func (e *Endpoint) RemoveSentPing(txID disco.TxID) (sentPingState, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	sp, ok := e.sentPing[txID]
	if ok {
		delete(e.sentPing, txID)
	}
	return sp, ok
}

// NoteEndpointAddr records a candidate address for this peer.
// Called when we learn about a new address (e.g., from CallMeMaybe).
func (e *Endpoint) NoteEndpointAddr(addr netip.AddrPort) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.endpointState == nil {
		e.endpointState = make(map[netip.AddrPort]*endpointAddrState)
	}
	if _, ok := e.endpointState[addr]; !ok {
		e.endpointState[addr] = &endpointAddrState{addr: addr}
	}
}

// NotePongFrom records a successful Pong from a candidate address.
// Returns the round-trip latency.
func (e *Endpoint) NotePongFrom(addr netip.AddrPort, txID disco.TxID) time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now()
	var latency time.Duration

	// Find the matching sent ping to compute RTT.
	if sp, ok := e.sentPing[txID]; ok {
		latency = now.Sub(sp.at)
		delete(e.sentPing, txID)
	}

	// Update the endpoint address state.
	if e.endpointState == nil {
		e.endpointState = make(map[netip.AddrPort]*endpointAddrState)
	}
	st, ok := e.endpointState[addr]
	if !ok {
		st = &endpointAddrState{addr: addr}
		e.endpointState[addr] = st
	}
	st.lastPong = now
	st.latency = latency
	st.reachable = true

	// Update bestAddr if this is better (lower latency or first reachable).
	if !e.bestAddrValid || latency < e.bestAddrLatencyLocked() {
		e.bestAddr = addr
		e.bestAddrValid = true
		e.bestAddrAt = now
	}

	return latency
}

// bestAddrLatencyLocked returns the latency of the current bestAddr.
// Must be called with e.mu held.
func (e *Endpoint) bestAddrLatencyLocked() time.Duration {
	if st, ok := e.endpointState[e.bestAddr]; ok {
		return st.latency
	}
	return time.Hour // Effectively infinite.
}

// CandidateAddrs returns all known candidate addresses for this peer.
func (e *Endpoint) CandidateAddrs() []netip.AddrPort {
	e.mu.Lock()
	defer e.mu.Unlock()
	addrs := make([]netip.AddrPort, 0, len(e.endpointState))
	for ap := range e.endpointState {
		addrs = append(addrs, ap)
	}
	return addrs
}

// NeedsDisco reports whether this endpoint needs a Disco traversal attempt.
// True if we have no valid bestAddr and haven't started a traversal yet.
func (e *Endpoint) NeedsDisco() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return !e.bestAddrValid && !e.discoTraversalStarted
}

// MarkDiscoStarted marks that a Disco traversal has been initiated.
func (e *Endpoint) MarkDiscoStarted() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.discoTraversalStarted = true
}

// ResetDisco resets the Disco traversal state, allowing a new traversal.
func (e *Endpoint) ResetDisco() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.discoTraversalStarted = false
	e.sentPing = nil
	e.endpointState = nil
}

// fmtDERP formats a DERP region as a string identifier.
func (e *Endpoint) fmtDERP(region int) string {
	return "derp-" + itoa(region)
}

// itoa is a simple int-to-string without importing strconv.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	if n < 0 {
		return "-" + itoa(-n)
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
