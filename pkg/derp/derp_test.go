package derp

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/mct-joken/mct/pkg/key"
)

// TestServerClientHandshake verifies that a client can connect to a server
// and complete the NaCl box handshake.
func TestServerClientHandshake(t *testing.T) {
	srv, srvConn, clientConn := setupServerClient(t)
	defer srv.Close()
	defer srvConn.Close()
	defer clientConn.Close()

	// Create the DERP client (performs handshake).
	logf := t.Logf
	client, err := NewClient(clientConn, genPrivKey(t), logf)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	// The server should learn the client's public key.
	if client.ServerPublicKey().IsZero() {
		t.Error("client did not learn server public key")
	}
}

// TestServerRelayPacket tests that the server relays packets between two clients.
func TestServerRelayPacket(t *testing.T) {
	// Generate keys for two clients.
	privA, pubA := genKeyPair(t)
	privB, pubB := genKeyPair(t)

	// Create server.
	srvPriv, _ := genKeyPair(t)
	srv, err := NewServer(ServerConfig{
		PrivateKey: srvPriv,
		Logf:       t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Create pipe pairs for two clients.
	srvConnA, clientConnA := net.Pipe()
	srvConnB, clientConnB := net.Pipe()

	// Run server accept for both clients.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	errCh := make(chan error, 2)
	go func() { errCh <- srv.Accept(ctx, srvConnA) }()
	go func() { errCh <- srv.Accept(ctx, srvConnB) }()

	// Connect client A.
	clientA, err := NewClient(clientConnA, privA, t.Logf)
	if err != nil {
		t.Fatalf("NewClient A: %v", err)
	}
	defer clientA.Close()

	// Connect client B.
	clientB, err := NewClient(clientConnB, privB, t.Logf)
	if err != nil {
		t.Fatalf("NewClient B: %v", err)
	}
	defer clientB.Close()

	// Wait for the server to register both clients.
	time.Sleep(100 * time.Millisecond)
	if got := srv.ClientCount(); got != 2 {
		t.Fatalf("server has %d clients, want 2", got)
	}

	// Client A sends a packet to Client B.
	testData := []byte("hello from A to B via DERP relay!")
	if err := clientA.Send(pubB, testData); err != nil {
		t.Fatalf("client A send: %v", err)
	}

	// Client B should receive the packet.
	msg, err := clientB.Recv()
	if err != nil {
		t.Fatalf("client B recv: %v", err)
	}

	pkt, ok := msg.(ReceivedPacket)
	if !ok {
		t.Fatalf("expected ReceivedPacket, got %T", msg)
	}
	if pkt.Source != pubA {
		t.Errorf("source: got %s, want %s", pkt.Source.Hex()[:16], pubA.Hex()[:16])
	}
	if string(pkt.Data) != string(testData) {
		t.Errorf("data: got %q, want %q", pkt.Data, testData)
	}

	// Also test B -> A.
	testData2 := []byte("reply from B to A!")
	if err := clientB.Send(pubA, testData2); err != nil {
		t.Fatalf("client B send: %v", err)
	}

	msg, err = clientA.Recv()
	if err != nil {
		t.Fatalf("client A recv: %v", err)
	}
	pkt, ok = msg.(ReceivedPacket)
	if !ok {
		t.Fatalf("expected ReceivedPacket, got %T", msg)
	}
	if pkt.Source != pubB {
		t.Errorf("source: got %s, want %s", pkt.Source.Hex()[:16], pubB.Hex()[:16])
	}
	if string(pkt.Data) != string(testData2) {
		t.Errorf("data: got %q, want %q", pkt.Data, testData2)
	}
}

// TestServerMultiplePackets sends multiple packets and verifies ordering.
func TestServerMultiplePackets(t *testing.T) {
	privA, _ := genKeyPair(t)
	privB, pubB := genKeyPair(t)
	srvPriv, _ := genKeyPair(t)

	srv, err := NewServer(ServerConfig{PrivateKey: srvPriv, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	srvConnA, clientConnA := net.Pipe()
	srvConnB, clientConnB := net.Pipe()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	go srv.Accept(ctx, srvConnA)
	go srv.Accept(ctx, srvConnB)

	clientA, err := NewClient(clientConnA, privA, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer clientA.Close()

	clientB, err := NewClient(clientConnB, privB, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer clientB.Close()

	time.Sleep(100 * time.Millisecond)

	// Send 10 packets.
	const numPackets = 10
	for i := 0; i < numPackets; i++ {
		data := []byte{byte(i)}
		if err := clientA.Send(pubB, data); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}

	// Receive all 10.
	for i := 0; i < numPackets; i++ {
		msg, err := clientB.Recv()
		if err != nil {
			t.Fatalf("recv %d: %v", i, err)
		}
		pkt, ok := msg.(ReceivedPacket)
		if !ok {
			// Could be a KeepAlive — skip it.
			i--
			continue
		}
		if len(pkt.Data) != 1 || pkt.Data[0] != byte(i) {
			t.Errorf("packet %d: got data %v, want [%d]", i, pkt.Data, i)
		}
	}
}

// TestServerPeerGone verifies that when a client disconnects, the server
// does not crash (PeerGone notification is optional in Phase 2).
func TestServerPeerGone(t *testing.T) {
	privA, _ := genKeyPair(t)
	privB, pubB := genKeyPair(t)
	srvPriv, _ := genKeyPair(t)

	srv, err := NewServer(ServerConfig{PrivateKey: srvPriv, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	srvConnA, clientConnA := net.Pipe()
	srvConnB, clientConnB := net.Pipe()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	go srv.Accept(ctx, srvConnA)
	go srv.Accept(ctx, srvConnB)

	clientA, err := NewClient(clientConnA, privA, t.Logf)
	if err != nil {
		t.Fatal(err)
	}

	clientB, err := NewClient(clientConnB, privB, t.Logf)
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(100 * time.Millisecond)

	// Disconnect client B.
	clientB.Close()
	time.Sleep(100 * time.Millisecond)

	// Client A sends to (now disconnected) B — should not panic.
	err = clientA.Send(pubB, []byte("hello?"))
	if err != nil {
		// Send to the DERP server may succeed even if B is gone;
		// the packet is just dropped server-side.
		t.Logf("send after peer gone: %v (expected)", err)
	}

	clientA.Close()
}

// TestClientNotePreferred tests the NotePreferred message.
func TestClientNotePreferred(t *testing.T) {
	srv, srvConn, clientConn := setupServerClient(t)
	defer srv.Close()
	defer srvConn.Close()

	client, err := NewClient(clientConn, genPrivKey(t), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// Should not error.
	if err := client.NotePreferred(true); err != nil {
		t.Errorf("NotePreferred: %v", err)
	}
	if err := client.NotePreferred(false); err != nil {
		t.Errorf("NotePreferred false: %v", err)
	}
}

// --- helpers ---

func setupServerClient(t *testing.T) (*Server, net.Conn, net.Conn) {
	t.Helper()

	srvPriv, _ := genKeyPair(t)
	srv, err := NewServer(ServerConfig{
		PrivateKey: srvPriv,
		Logf:       t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}

	srvConn, clientConn := net.Pipe()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)

	go func() {
		defer cancel()
		srv.Accept(ctx, srvConn)
	}()

	return srv, srvConn, clientConn
}

func genPrivKey(t *testing.T) key.NodePrivate {
	t.Helper()
	priv, _, err := key.NewNode()
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func genKeyPair(t *testing.T) (key.NodePrivate, key.NodePublic) {
	t.Helper()
	priv, pub, err := key.NewNode()
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}
