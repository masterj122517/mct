// Package derp implements the DERP (Designated Encrypted Relay Protocol)
// for relaying WireGuard-encrypted packets between nodes that cannot
// establish direct UDP connections.
//
// DERP is a last-resort encrypted relay. Nodes first attempt direct UDP
// connections via NAT traversal (disco). When that fails, WireGuard
// ciphertext is relayed through a DERP server. The server never sees
// plaintext — it only forwards opaque encrypted packets addressed by
// Curve25519 public key.
//
// Wire format: every frame is [1B type][4B big-endian length][payload].
package derp

import (
	"encoding/json"

	"github.com/mct-joken/mct/pkg/key"
)

// ProtocolVersion is the DERP protocol version we implement.
const ProtocolVersion = 2

// MaxPacketSize is the maximum payload size for a single DERP packet.
const MaxPacketSize = 64 << 10 // 64 KiB

// KeepAliveInterval is how often the server sends keepalive frames.
const KeepAliveInterval = 60 // seconds

// ServerKeyMagic is the 8-byte magic prefix in FrameServerKey.
// "DERP🔑" in UTF-8.
var ServerKeyMagic = [8]byte{'D', 'E', 'R', 'P', 0xf0, 0x9f, 0x94, 0x91}

// Frame types.
const (
	FrameServerKey     FrameType = 0x01
	FrameClientInfo    FrameType = 0x02
	FrameServerInfo    FrameType = 0x03
	FrameSendPacket    FrameType = 0x04
	FrameRecvPacket    FrameType = 0x05
	FrameKeepAlive     FrameType = 0x06
	FrameNotePreferred FrameType = 0x07
	FramePeerGone      FrameType = 0x08
	FrameWatchConns    FrameType = 0x09
	FrameForwardPacket FrameType = 0x0a
	FramePeerPresent   FrameType = 0x10
	FrameClosePeer     FrameType = 0x11
	FramePing          FrameType = 0x12
	FramePong          FrameType = 0x13
	FrameHealth        FrameType = 0x14
	FrameRestarting    FrameType = 0x15
)

// FrameType is a DERP frame type byte.
type FrameType byte

func (ft FrameType) String() string {
	switch ft {
	case FrameServerKey:
		return "ServerKey"
	case FrameClientInfo:
		return "ClientInfo"
	case FrameServerInfo:
		return "ServerInfo"
	case FrameSendPacket:
		return "SendPacket"
	case FrameRecvPacket:
		return "RecvPacket"
	case FrameKeepAlive:
		return "KeepAlive"
	case FrameNotePreferred:
		return "NotePreferred"
	case FramePeerGone:
		return "PeerGone"
	case FramePing:
		return "Ping"
	case FramePong:
		return "Pong"
	case FrameHealth:
		return "Health"
	case FrameRestarting:
		return "Restarting"
	default:
		return "Unknown"
	}
}

// PeerGoneReason is the reason a peer is gone.
type PeerGoneReason byte

const (
	PeerGoneDisconnected PeerGoneReason = 0x00
	PeerGoneNotHere      PeerGoneReason = 0x01
)

// ClientInfo is sent by the client during the handshake, encrypted
// with NaCl box to the server's public key.
type ClientInfo struct {
	Version int `json:"version"`
}

// ServerInfo is sent by the server during the handshake, encrypted
// with NaCl box to the client's public key.
type ServerInfo struct {
	Version int `json:"version"`
}

// ReceivedPacket is a packet received from a DERP server.
type ReceivedPacket struct {
	Source key.NodePublic
	Data   []byte
}

// PeerGoneMessage indicates a peer has disconnected from the DERP server.
type PeerGoneMessage struct {
	Peer   key.NodePublic
	Reason PeerGoneReason
}

// PingMessage is a ping from the server.
type PingMessage struct {
	Data [8]byte
}

// HealthMessage is a health status from the server.
type HealthMessage struct {
	Problem string // empty means healthy
}

// ServerRestartingMessage indicates the server is restarting.
type ServerRestartingMessage struct {
	ReconnectInMs int32
	TryForMs      int32
}

// DERPMap describes the set of DERP servers available.
type DERPMap struct {
	Regions map[int]*DERPRegion `json:"regions"`
}

// DERPRegion is a geographic region with one or more DERP nodes.
type DERPRegion struct {
	RegionID   int         `json:"region_id"`
	RegionCode string      `json:"region_code"`
	RegionName string      `json:"region_name"`
	Nodes      []*DERPNode `json:"nodes"`
}

// DERPNode is a single DERP server in a region.
type DERPNode struct {
	Name     string `json:"name"`
	RegionID int    `json:"region_id"`
	HostName string `json:"host_name"`
	IPv4     string `json:"ipv4,omitempty"`
	IPv6     string `json:"ipv6,omitempty"`
	DERPPort int    `json:"derp_port"` // default 443
	STUNPort int    `json:"stun_port"` // default 3478, -1 to disable
}

// MarshalClientInfo serializes ClientInfo to JSON.
func MarshalClientInfo(ci *ClientInfo) ([]byte, error) {
	return json.Marshal(ci)
}

// UnmarshalClientInfo deserializes ClientInfo from JSON.
func UnmarshalClientInfo(data []byte) (*ClientInfo, error) {
	var ci ClientInfo
	if err := json.Unmarshal(data, &ci); err != nil {
		return nil, err
	}
	return &ci, nil
}

// MarshalServerInfo serializes ServerInfo to JSON.
func MarshalServerInfo(si *ServerInfo) ([]byte, error) {
	return json.Marshal(si)
}

// UnmarshalServerInfo deserializes ServerInfo from JSON.
func UnmarshalServerInfo(data []byte) (*ServerInfo, error) {
	var si ServerInfo
	if err := json.Unmarshal(data, &si); err != nil {
		return nil, err
	}
	return &si, nil
}
