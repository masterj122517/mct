package derp

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/nacl/box"

	"github.com/mct-joken/mct/pkg/key"
)

// Server is a DERP relay server.
// It accepts connections (already HTTP-upgraded), performs the DERP handshake,
// and relays packets between clients addressed by public key.
type Server struct {
	privateKey key.NodePrivate
	publicKey  key.NodePublic

	logf func(format string, args ...any)

	mu      sync.Mutex
	closed  bool
	clients map[key.NodePublic]*sclient // connected clients
	// clientSets allows multiple connections from the same public key.
	// For simplicity in Phase 2 we keep only the latest connection.
}

// sclient is a server-side client connection.
type sclient struct {
	key  key.NodePublic
	conn net.Conn
	bw   *bufio.Writer
	br   *bufio.Reader

	// sendQueue is for normal data packets (WireGuard ciphertext).
	sendQueue chan pkt

	// discoSendQueue is a priority queue for Disco signaling packets.
	// These are processed before sendQueue to ensure NAT traversal
	// signaling is never blocked by bulk data.
	discoSendQueue chan pkt

	// sendPongCh carries pong responses to send.
	sendPongCh chan [8]byte

	// preferred is true if this is the client's home DERP server.
	preferred bool

	// done is closed when the client is being torn down.
	done chan struct{}

	server *Server
}

type pkt struct {
	src  key.NodePublic
	data []byte
}

// ServerConfig configures a DERP server.
type ServerConfig struct {
	// PrivateKey is the server's Curve25519 private key.
	PrivateKey key.NodePrivate

	// Logf is the logging function. Uses log.Printf if nil.
	Logf func(format string, args ...any)
}

// NewServer creates a new DERP server.
func NewServer(cfg ServerConfig) (*Server, error) {
	pub, err := cfg.PrivateKey.Public()
	if err != nil {
		return nil, fmt.Errorf("derp server: compute public key: %w", err)
	}
	logf := cfg.Logf
	if logf == nil {
		logf = log.Printf
	}
	return &Server{
		privateKey: cfg.PrivateKey,
		publicKey:  pub,
		logf:       logf,
		clients:    make(map[key.NodePublic]*sclient),
	}, nil
}

// PublicKey returns the server's public key.
func (s *Server) PublicKey() key.NodePublic {
	return s.publicKey
}

// Accept handles a new client connection that has already been HTTP-upgraded
// to the DERP protocol. It performs the handshake and then runs the client
// read/write loops. Blocks until the client disconnects or ctx is cancelled.
func (s *Server) Accept(ctx context.Context, nc net.Conn) error {
	br := bufio.NewReaderSize(nc, 64<<10)
	bw := bufio.NewWriterSize(nc, 64<<10)

	// 1. Send FrameServerKey.
	if err := WriteServerKey(bw, s.publicKey); err != nil {
		return fmt.Errorf("derp server: write server key: %w", err)
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("derp server: flush server key: %w", err)
	}

	// 2. Read FrameClientInfo.
	clientPub, err := s.readClientInfo(br)
	if err != nil {
		return fmt.Errorf("derp server: read client info: %w", err)
	}

	// 3. Send FrameServerInfo.
	if err := s.writeServerInfo(bw, clientPub); err != nil {
		return fmt.Errorf("derp server: write server info: %w", err)
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("derp server: flush server info: %w", err)
	}

	s.logf("derp server: client %s connected", clientPub.Hex()[:16])

	// 4. Create client and register.
	c := &sclient{
		key:            clientPub,
		conn:           nc,
		bw:             bw,
		br:             br,
		sendQueue:      make(chan pkt, 32),
		discoSendQueue: make(chan pkt, 32),
		sendPongCh:     make(chan [8]byte, 8),
		done:           make(chan struct{}),
		server:         s,
	}

	s.registerClient(c)
	defer s.unregisterClient(c)

	// 5. Run read and write loops.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)

	// Writer goroutine.
	go func() {
		defer wg.Done()
		c.runWriter(ctx)
		cancel() // if writer exits, kill reader too
	}()

	// Reader goroutine (runs in current goroutine conceptually,
	// but we start it in a goroutine so wg.Wait works).
	go func() {
		defer wg.Done()
		c.runReader(ctx)
		cancel() // if reader exits, kill writer too
	}()

	wg.Wait()
	return nil
}

// Close shuts down the server.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	// Close all client connections.
	for _, c := range s.clients {
		c.conn.Close()
	}
	s.logf("derp server: closed")
	return nil
}

// ClientCount returns the number of connected clients.
func (s *Server) ClientCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.clients)
}

// readClientInfo reads and decrypts the FrameClientInfo.
// Returns the client's public key.
func (s *Server) readClientInfo(br *bufio.Reader) (key.NodePublic, error) {
	ft, payload, err := ReadFrame(br)
	if err != nil {
		return key.NodePublic{}, err
	}
	if ft != FrameClientInfo {
		return key.NodePublic{}, fmt.Errorf("expected FrameClientInfo, got %s", ft)
	}

	// Payload: [32B client public key][NaCl box encrypted ClientInfo]
	if len(payload) < 32 {
		return key.NodePublic{}, fmt.Errorf("client info payload too short: %d", len(payload))
	}
	var clientPub key.NodePublic
	copy(clientPub[:], payload[:32])

	// Decrypt the NaCl box.
	encrypted := payload[32:]
	if len(encrypted) < 24 {
		return key.NodePublic{}, fmt.Errorf("client info encrypted data too short")
	}
	var nonce [24]byte
	copy(nonce[:], encrypted[:24])
	sealed := encrypted[24:]

	var serverPriv [32]byte
	copy(serverPriv[:], s.privateKey[:])
	var clientPubArr [32]byte
	copy(clientPubArr[:], clientPub[:])

	plaintext, ok := box.Open(nil, sealed, &nonce, &clientPubArr, &serverPriv)
	if !ok {
		return key.NodePublic{}, fmt.Errorf("client info NaCl box open failed")
	}

	// Parse ClientInfo JSON — we verify it's valid but don't strictly need the content.
	var ci ClientInfo
	if err := json.Unmarshal(plaintext, &ci); err != nil {
		return key.NodePublic{}, fmt.Errorf("unmarshal client info: %w", err)
	}

	return clientPub, nil
}

// writeServerInfo encrypts and writes the FrameServerInfo.
func (s *Server) writeServerInfo(bw *bufio.Writer, clientPub key.NodePublic) error {
	si := ServerInfo{Version: ProtocolVersion}
	plaintext, err := json.Marshal(si)
	if err != nil {
		return err
	}

	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}

	var serverPriv [32]byte
	copy(serverPriv[:], s.privateKey[:])
	var clientPubArr [32]byte
	copy(clientPubArr[:], clientPub[:])

	sealed := box.Seal(nil, plaintext, &nonce, &clientPubArr, &serverPriv)

	// Payload: [24B nonce][sealed data]
	payload := make([]byte, 24+len(sealed))
	copy(payload[:24], nonce[:])
	copy(payload[24:], sealed)

	return WriteFrame(bw, FrameServerInfo, payload)
}

// registerClient adds a client to the server's client map.
func (s *Server) registerClient(c *sclient) {
	s.mu.Lock()
	defer s.mu.Unlock()

	old, ok := s.clients[c.key]
	if ok {
		// Evict the old connection from the same public key.
		s.logf("derp server: evicting old connection for %s", c.key.Hex()[:16])
		old.conn.Close()
	}
	s.clients[c.key] = c
}

// unregisterClient removes a client and notifies peers.
func (s *Server) unregisterClient(c *sclient) {
	s.mu.Lock()
	defer s.mu.Unlock()

	current, ok := s.clients[c.key]
	if ok && current == c {
		delete(s.clients, c.key)
		s.logf("derp server: client %s disconnected", c.key.Hex()[:16])
	}
	close(c.done)
	c.conn.Close()
}

// forwardPacket sends a packet from src to dst.
// Returns true if the destination client was found.
func (s *Server) forwardPacket(src key.NodePublic, dst key.NodePublic, data []byte) bool {
	s.mu.Lock()
	c, ok := s.clients[dst]
	s.mu.Unlock()

	if !ok {
		return false
	}

	// Make a copy of the data since the caller's buffer may be reused.
	dataCopy := make([]byte, len(data))
	copy(dataCopy, data)

	p := pkt{src: src, data: dataCopy}

	// Try disco queue first (disco packets are small and latency-sensitive).
	// A simple heuristic: packets < 256 bytes go to the disco queue.
	if len(data) < 256 {
		select {
		case c.discoSendQueue <- p:
			return true
		default:
			// Disco queue full, fall through to normal queue.
		}
	}

	select {
	case c.sendQueue <- p:
		return true
	default:
		// Queue full — drop the packet. The client is too slow.
		s.logf("derp server: dropping packet to %s (queue full)", dst.Hex()[:16])
		return false
	}
}

// --- sclient methods ---

// runReader reads frames from the client and processes them.
func (c *sclient) runReader(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		// Set read deadline so we detect dead connections.
		c.conn.SetReadDeadline(time.Now().Add(120 * time.Second))

		ft, payload, err := ReadFrame(c.br)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				c.server.logf("derp server: read from %s: %v", c.key.Hex()[:16], err)
			}
			return
		}

		switch ft {
		case FrameSendPacket:
			c.handleSendPacket(payload)
		case FrameNotePreferred:
			if len(payload) > 0 {
				c.preferred = payload[0] == 1
			}
		case FramePing:
			if len(payload) == 8 {
				var data [8]byte
				copy(data[:], payload)
				select {
				case c.sendPongCh <- data:
				default:
				}
			}
		case FrameKeepAlive:
			// Client keepalive — just resets the read deadline.
		default:
			c.server.logf("derp server: unknown frame type %d from %s", ft, c.key.Hex()[:16])
		}
	}
}

// runWriter writes frames to the client from the send queues.
func (c *sclient) runWriter(ctx context.Context) {
	keepAlive := time.NewTicker(time.Duration(KeepAliveInterval) * time.Second)
	defer keepAlive.Stop()

	for {
		// Priority: pong > disco > data > keepalive.
		select {
		case <-ctx.Done():
			return
		case data := <-c.sendPongCh:
			if err := c.writeFrameAndFlush(FramePong, data[:]); err != nil {
				return
			}
		default:
		}

		select {
		case <-ctx.Done():
			return
		case data := <-c.sendPongCh:
			if err := c.writeFrameAndFlush(FramePong, data[:]); err != nil {
				return
			}
		case p := <-c.discoSendQueue:
			if err := c.writeRecvPacketAndFlush(p); err != nil {
				return
			}
		case p := <-c.sendQueue:
			if err := c.writeRecvPacketAndFlush(p); err != nil {
				return
			}
		case <-keepAlive.C:
			if err := c.writeFrameAndFlush(FrameKeepAlive, nil); err != nil {
				return
			}
		}
	}
}

// handleSendPacket processes a SendPacket frame from this client.
func (c *sclient) handleSendPacket(payload []byte) {
	dst, data, err := ParseSendPacket(payload)
	if err != nil {
		c.server.logf("derp server: bad send packet from %s: %v", c.key.Hex()[:16], err)
		return
	}

	var dstKey key.NodePublic
	copy(dstKey[:], dst[:])

	if !c.server.forwardPacket(c.key, dstKey, data) {
		// Destination not connected — could send PeerGone, but in Phase 2
		// we silently drop (the client will retry via other paths).
	}
}

// writeRecvPacketAndFlush writes a RecvPacket frame to this client.
func (c *sclient) writeRecvPacketAndFlush(p pkt) error {
	if err := WriteRecvPacket(c.bw, p.src, p.data); err != nil {
		return err
	}
	return c.bw.Flush()
}

// writeFrameAndFlush writes a frame and flushes.
func (c *sclient) writeFrameAndFlush(ft FrameType, payload []byte) error {
	if err := WriteFrame(c.bw, ft, payload); err != nil {
		return err
	}
	return c.bw.Flush()
}
