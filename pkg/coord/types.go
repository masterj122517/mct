// Package coord implements the coordination service for MCT nodes.
// The coordination server manages node registration, key exchange,
// virtual IP allocation, and network topology distribution.
//
// Architecture:
//   - REST API: node registration, network creation/deletion
//   - WebSocket: real-time topology push to connected nodes
//   - Virtual IP allocator: auto-assign within network CIDR
//   - DERP Map management and distribution
//   - Simple token-based authentication
package coord

import (
	"net/netip"

	"github.com/mct-joken/mct/pkg/derp"
	"github.com/mct-joken/mct/pkg/key"
)

// NodeRegistration is sent by a node when it registers with the coordination server.
type NodeRegistration struct {
	// NodeKey is the node's WireGuard public key.
	NodeKey key.NodePublic `json:"node_key"`

	// DiscoKey is the node's Disco public key (for NaCl box NAT traversal).
	DiscoKey key.DiscoPublic `json:"disco_key"`

	// Endpoints are the node's candidate addresses discovered via STUN.
	Endpoints []netip.AddrPort `json:"endpoints"`

	// DERPRegion is the node's home DERP region.
	DERPRegion int `json:"derp_region"`

	// OS is the node's operating system.
	OS string `json:"os"`

	// Hostname is the node's hostname.
	Hostname string `json:"hostname"`

	// NetworkID is the network the node wants to join.
	// Empty on first registration — the server may auto-assign.
	NetworkID string `json:"network_id,omitempty"`

	// Token is the authentication token.
	Token string `json:"token,omitempty"`
}

// NodeRegistrationResponse is returned by the server after successful registration.
type NodeRegistrationResponse struct {
	// NodeID is the server-assigned unique ID for this node.
	NodeID string `json:"node_id"`

	// VirtualIP is the assigned virtual IP for this node.
	VirtualIP netip.Prefix `json:"virtual_ip"`

	// NetworkID is the network the node was placed into.
	NetworkID string `json:"network_id"`
}

// NetworkMap is the complete topology pushed to each node.
// It contains the node's own IP and all peers it should connect to.
type NetworkMap struct {
	// NodeIP is the virtual IP assigned to this node (with prefix).
	NodeIP netip.Prefix `json:"node_ip"`

	// Peers are all other nodes in the same network.
	Peers []PeerInfo `json:"peers"`

	// DERPMap is the set of DERP relay servers.
	DERPMap *derp.DERPMap `json:"derp_map,omitempty"`
}

// PeerInfo describes a single peer in the network.
type PeerInfo struct {
	// NodeKey is the peer's WireGuard public key.
	NodeKey key.NodePublic `json:"node_key"`

	// DiscoKey is the peer's Disco public key.
	DiscoKey key.DiscoPublic `json:"disco_key"`

	// VirtualIP is the peer's virtual IP address.
	VirtualIP netip.Addr `json:"virtual_ip"`

	// Endpoints are the peer's candidate addresses.
	Endpoints []netip.AddrPort `json:"endpoints"`

	// DERPRegion is the peer's home DERP region.
	DERPRegion int `json:"derp_region"`

	// Hostname is the peer's hostname.
	Hostname string `json:"hostname"`

	// Online indicates whether the peer is currently connected.
	Online bool `json:"online"`
}

// CreateNetworkRequest is sent to create a new virtual network.
type CreateNetworkRequest struct {
	// Name is a human-readable name for the network.
	Name string `json:"name"`

	// CIDR is the virtual IP range for the network (e.g. "10.100.0.0/24").
	CIDR netip.Prefix `json:"cidr"`

	// Token is the authentication token.
	Token string `json:"token,omitempty"`
}

// CreateNetworkResponse is returned after creating a network.
type CreateNetworkResponse struct {
	// NetworkID is the unique identifier for the created network.
	NetworkID string `json:"network_id"`

	// Name is the network name.
	Name string `json:"name"`

	// CIDR is the network's IP range.
	CIDR netip.Prefix `json:"cidr"`
}

// NetworkInfo describes a virtual network.
type NetworkInfo struct {
	// NetworkID is the unique identifier.
	NetworkID string `json:"network_id"`

	// Name is the human-readable name.
	Name string `json:"name"`

	// CIDR is the network's IP range.
	CIDR netip.Prefix `json:"cidr"`

	// Nodes are all registered nodes in this network.
	Nodes []PeerInfo `json:"nodes"`

	// DERPMap is the DERP server configuration for this network.
	DERPMap *derp.DERPMap `json:"derp_map,omitempty"`
}

// SyncMessage is sent over the WebSocket connection to push updates.
type SyncMessage struct {
	// Type indicates the kind of sync message.
	Type SyncMessageType `json:"type"`

	// NetworkMap is the full topology (sent on Type == SyncFull or SyncUpdate).
	NetworkMap *NetworkMap `json:"network_map,omitempty"`

	// PeerJoined is set when Type == SyncPeerJoined.
	PeerJoined *PeerInfo `json:"peer_joined,omitempty"`

	// PeerLeft is set when Type == SyncPeerLeft (node key of departed peer).
	PeerLeft *key.NodePublic `json:"peer_left,omitempty"`

	// DERPMap is sent when Type == SyncDERPMapUpdate.
	DERPMap *derp.DERPMap `json:"derp_map,omitempty"`
}

// SyncMessageType identifies the kind of WebSocket sync message.
type SyncMessageType string

const (
	// SyncFull is a full network map push (sent on initial connect).
	SyncFull SyncMessageType = "full"

	// SyncUpdate is an incremental network map update.
	SyncUpdate SyncMessageType = "update"

	// SyncPeerJoined indicates a new peer joined the network.
	SyncPeerJoined SyncMessageType = "peer_joined"

	// SyncPeerLeft indicates a peer left the network.
	SyncPeerLeft SyncMessageType = "peer_left"

	// SyncDERPMapUpdate indicates the DERP map was updated.
	SyncDERPMapUpdate SyncMessageType = "derp_map_update"
)

// NodeUpdate is sent by nodes over WebSocket to update their state.
type NodeUpdate struct {
	// Endpoints are the node's latest candidate addresses.
	Endpoints []netip.AddrPort `json:"endpoints,omitempty"`

	// DERPRegion is the node's current home DERP region.
	DERPRegion int `json:"derp_region,omitempty"`

	// Offline signals that the node is going offline (graceful shutdown).
	Offline bool `json:"offline,omitempty"`
}
