package magicsock

import (
	"net/netip"
	"sync"

	"github.com/mct-joken/mct/pkg/key"
)

// peerMap provides indexed lookup of peers by various keys.
// All access is protected by an internal RWMutex.
//
// Indexes:
//   - byNodeKey:  WireGuard public key -> peerInfo
//   - byIPPort:   known IP:Port -> peerInfo
//   - byDiscoKey: Disco public key -> peerInfo (Phase 3)
type peerMap struct {
	mu         sync.RWMutex
	byNodeKey  map[key.NodePublic]*peerInfo
	byIPPort   map[netip.AddrPort]*peerInfo
	byDiscoKey map[key.DiscoPublic]*peerInfo
}

// peerInfo holds per-peer state.
type peerInfo struct {
	NodeKey  key.NodePublic
	Endpoint *Endpoint
}

func newPeerMap() *peerMap {
	return &peerMap{
		byNodeKey:  make(map[key.NodePublic]*peerInfo),
		byIPPort:   make(map[netip.AddrPort]*peerInfo),
		byDiscoKey: make(map[key.DiscoPublic]*peerInfo),
	}
}

// SetPeer adds or updates a peer in the map.
func (pm *peerMap) SetPeer(nodeKey key.NodePublic, ep *Endpoint) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	// Remove old IP:Port and disco key entries if the endpoint changed.
	if old, ok := pm.byNodeKey[nodeKey]; ok {
		if old.Endpoint != nil {
			if old.Endpoint.dst.IsValid() {
				delete(pm.byIPPort, old.Endpoint.dst)
			}
			if !old.Endpoint.discoKey.IsZero() {
				delete(pm.byDiscoKey, old.Endpoint.discoKey)
			}
		}
	}

	pi := &peerInfo{
		NodeKey:  nodeKey,
		Endpoint: ep,
	}
	pm.byNodeKey[nodeKey] = pi
	if ep.dst.IsValid() {
		pm.byIPPort[ep.dst] = pi
	}
	if !ep.discoKey.IsZero() {
		pm.byDiscoKey[ep.discoKey] = pi
	}
}

// SetPeerIPPort adds or updates the IP:Port index for a peer.
// This is used when a new direct path is discovered via Disco.
func (pm *peerMap) SetPeerIPPort(ap netip.AddrPort, pi *peerInfo) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	pm.byIPPort[ap] = pi
}

// ByNodeKey looks up a peer by WireGuard public key.
func (pm *peerMap) ByNodeKey(k key.NodePublic) (*peerInfo, bool) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	pi, ok := pm.byNodeKey[k]
	return pi, ok
}

// ByIPPort looks up a peer by remote IP:Port.
func (pm *peerMap) ByIPPort(ap netip.AddrPort) (*peerInfo, bool) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	pi, ok := pm.byIPPort[ap]
	return pi, ok
}

// ByDiscoKey looks up a peer by Disco public key.
func (pm *peerMap) ByDiscoKey(k key.DiscoPublic) (*peerInfo, bool) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	pi, ok := pm.byDiscoKey[k]
	return pi, ok
}

// RemovePeer removes a peer by node key.
func (pm *peerMap) RemovePeer(k key.NodePublic) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	pi, ok := pm.byNodeKey[k]
	if !ok {
		return
	}
	delete(pm.byNodeKey, k)
	if pi.Endpoint != nil {
		if pi.Endpoint.dst.IsValid() {
			delete(pm.byIPPort, pi.Endpoint.dst)
		}
		if !pi.Endpoint.discoKey.IsZero() {
			delete(pm.byDiscoKey, pi.Endpoint.discoKey)
		}
	}
}
