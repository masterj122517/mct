package derp

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/nacl/box"

	"github.com/mct-joken/mct/pkg/key"
)

// Client is a DERP client that connects to a single DERP server.
// It performs the handshake and provides methods to send and receive packets.
type Client struct {
	privateKey key.NodePrivate
	publicKey  key.NodePublic
	serverPub  key.NodePublic // learned during handshake

	conn net.Conn
	bw   *bufio.Writer
	br   *bufio.Reader

	mu     sync.Mutex
	closed bool

	logf func(format string, args ...any)
}

// NewClient creates a DERP client over an already-established connection
// (typically after HTTP upgrade). It performs the DERP handshake.
func NewClient(nc net.Conn, priv key.NodePrivate, logf func(format string, args ...any)) (*Client, error) {
	pub, err := priv.Public()
	if err != nil {
		return nil, fmt.Errorf("derp client: compute public key: %w", err)
	}

	c := &Client{
		privateKey: priv,
		publicKey:  pub,
		conn:       nc,
		br:         bufio.NewReaderSize(nc, 64<<10),
		bw:         bufio.NewWriterSize(nc, 64<<10),
		logf:       logf,
	}

	if err := c.handshake(); err != nil {
		nc.Close()
		return nil, err
	}

	return c, nil
}

// ServerPublicKey returns the DERP server's public key, learned during handshake.
func (c *Client) ServerPublicKey() key.NodePublic {
	return c.serverPub
}

// handshake performs the DERP client handshake:
// 1. Read FrameServerKey
// 2. Send FrameClientInfo (NaCl box encrypted)
// 3. Read FrameServerInfo (NaCl box encrypted)
func (c *Client) handshake() error {
	// Set a deadline for the entire handshake.
	c.conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer c.conn.SetDeadline(time.Time{})

	// 1. Read FrameServerKey.
	ft, payload, err := ReadFrame(c.br)
	if err != nil {
		return fmt.Errorf("derp client: read server key: %w", err)
	}
	if ft != FrameServerKey {
		return fmt.Errorf("derp client: expected FrameServerKey, got %s", ft)
	}
	serverPubArr, err := ParseServerKey(payload)
	if err != nil {
		return err
	}
	copy(c.serverPub[:], serverPubArr[:])

	// 2. Send FrameClientInfo.
	if err := c.writeClientInfo(); err != nil {
		return err
	}
	if err := c.bw.Flush(); err != nil {
		return fmt.Errorf("derp client: flush client info: %w", err)
	}

	// 3. Read FrameServerInfo.
	ft, payload, err = ReadFrame(c.br)
	if err != nil {
		return fmt.Errorf("derp client: read server info: %w", err)
	}
	if ft != FrameServerInfo {
		return fmt.Errorf("derp client: expected FrameServerInfo, got %s", ft)
	}

	// Decrypt ServerInfo.
	if len(payload) < 24 {
		return fmt.Errorf("derp client: server info too short")
	}
	var nonce [24]byte
	copy(nonce[:], payload[:24])
	sealed := payload[24:]

	var clientPriv [32]byte
	copy(clientPriv[:], c.privateKey[:])

	plaintext, ok := box.Open(nil, sealed, &nonce, &serverPubArr, &clientPriv)
	if !ok {
		return fmt.Errorf("derp client: server info NaCl box open failed")
	}

	var si ServerInfo
	if err := json.Unmarshal(plaintext, &si); err != nil {
		return fmt.Errorf("derp client: unmarshal server info: %w", err)
	}

	c.logf("derp client: connected to server %s (version %d)", c.serverPub.Hex()[:16], si.Version)
	return nil
}

// writeClientInfo writes the FrameClientInfo frame.
// Payload: [32B client public key][24B nonce][NaCl box sealed ClientInfo JSON]
func (c *Client) writeClientInfo() error {
	ci := ClientInfo{Version: ProtocolVersion}
	plaintext, err := json.Marshal(ci)
	if err != nil {
		return err
	}

	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}

	var clientPriv [32]byte
	copy(clientPriv[:], c.privateKey[:])
	var serverPubArr [32]byte
	copy(serverPubArr[:], c.serverPub[:])

	sealed := box.Seal(nil, plaintext, &nonce, &serverPubArr, &clientPriv)

	// Payload: [32B pubkey][24B nonce][sealed]
	payload := make([]byte, 32+24+len(sealed))
	copy(payload[:32], c.publicKey[:])
	copy(payload[32:56], nonce[:])
	copy(payload[56:], sealed)

	return WriteFrame(c.bw, FrameClientInfo, payload)
}

// Send sends a packet to the given destination public key via the DERP server.
func (c *Client) Send(dst key.NodePublic, data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errors.New("derp client: closed")
	}

	var dstArr [32]byte
	copy(dstArr[:], dst[:])
	if err := WriteSendPacket(c.bw, dstArr, data); err != nil {
		return err
	}
	return c.bw.Flush()
}

// NotePreferred tells the server whether this is our home DERP.
func (c *Client) NotePreferred(preferred bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errors.New("derp client: closed")
	}

	if err := WriteNotePreferred(c.bw, preferred); err != nil {
		return err
	}
	return c.bw.Flush()
}

// SendPong replies to a server ping.
func (c *Client) SendPong(data [8]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errors.New("derp client: closed")
	}

	if err := WritePong(c.bw, data); err != nil {
		return err
	}
	return c.bw.Flush()
}

// RecvMessage is a union type for messages received from the DERP server.
type RecvMessage interface {
	recvMessage() // marker method
}

func (ReceivedPacket) recvMessage()          {}
func (PeerGoneMessage) recvMessage()         {}
func (PingMessage) recvMessage()             {}
func (HealthMessage) recvMessage()           {}
func (ServerRestartingMessage) recvMessage() {}
func (KeepAliveMessage) recvMessage()        {}

// KeepAliveMessage is a keepalive from the server.
type KeepAliveMessage struct{}

// Recv reads the next message from the DERP server.
// Blocks until a message is available.
func (c *Client) Recv() (RecvMessage, error) {
	for {
		ft, payload, err := ReadFrame(c.br)
		if err != nil {
			return nil, err
		}

		switch ft {
		case FrameRecvPacket:
			srcArr, data, err := ParseRecvPacket(payload)
			if err != nil {
				return nil, err
			}
			var src key.NodePublic
			copy(src[:], srcArr[:])
			return ReceivedPacket{Source: src, Data: data}, nil

		case FramePeerGone:
			pubArr, reason, err := ParsePeerGone(payload)
			if err != nil {
				return nil, err
			}
			var pub key.NodePublic
			copy(pub[:], pubArr[:])
			return PeerGoneMessage{Peer: pub, Reason: reason}, nil

		case FramePing:
			if len(payload) >= 8 {
				var data [8]byte
				copy(data[:], payload[:8])
				return PingMessage{Data: data}, nil
			}

		case FrameKeepAlive:
			return KeepAliveMessage{}, nil

		case FrameHealth:
			return HealthMessage{Problem: string(payload)}, nil

		case FrameRestarting:
			if len(payload) >= 8 {
				reconnect := int32(binary.BigEndian.Uint32(payload[0:4]))
				tryFor := int32(binary.BigEndian.Uint32(payload[4:8]))
				return ServerRestartingMessage{
					ReconnectInMs: reconnect,
					TryForMs:      tryFor,
				}, nil
			}

		default:
			// Unknown frame type — skip it.
			c.logf("derp client: unknown frame type %d", ft)
		}
	}
}

// Close closes the DERP client connection.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	return c.conn.Close()
}

// Closed reports whether the client has been closed.
func (c *Client) Closed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// LocalAddr returns the local network address, if known.
func (c *Client) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

// RemoteAddr returns the remote network address.
func (c *Client) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

// compile-time check
var _ io.Closer = (*Client)(nil)
