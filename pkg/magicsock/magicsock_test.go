package magicsock

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/mct-joken/mct/pkg/disco"
	"github.com/mct-joken/mct/pkg/key"
)

// TestConnBindInterface verifies that Conn satisfies the conn.Bind interface.
func TestConnBindInterface(t *testing.T) {
	var _ conn.Bind = (*Conn)(nil)
}

// TestEndpointInterface verifies that Endpoint satisfies the conn.Endpoint interface.
func TestEndpointInterface(t *testing.T) {
	var _ conn.Endpoint = (*Endpoint)(nil)
}

func TestOpenClose(t *testing.T) {
	c := NewConn(Options{Logf: t.Logf})

	fns, port, err := c.Open(0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if port == 0 {
		t.Fatal("got port 0")
	}
	if len(fns) == 0 {
		t.Fatal("no receive functions")
	}
	t.Logf("opened on port %d with %d receive funcs", port, len(fns))

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestSendReceive(t *testing.T) {
	// Create two Conns and send a packet between them.
	c1 := NewConn(Options{Logf: t.Logf})
	c2 := NewConn(Options{Logf: t.Logf})

	fns1, port1, err := c1.Open(0)
	if err != nil {
		t.Fatalf("c1 Open: %v", err)
	}
	defer c1.Close()

	fns2, port2, err := c2.Open(0)
	if err != nil {
		t.Fatalf("c2 Open: %v", err)
	}
	defer c2.Close()

	_ = fns1 // c1's receive functions (not used in this test direction)

	// Send from c1 to c2.
	payload := []byte("hello from c1")
	dst := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port2))
	ep := &Endpoint{dst: dst}

	err = c1.Send([][]byte{payload}, ep)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}

	// Receive on c2 using its first receive function.
	recvFn := fns2[0]
	bufs := make([][]byte, 1)
	bufs[0] = make([]byte, 2048)
	sizes := make([]int, 1)
	eps := make([]conn.Endpoint, 1)

	n, err := recvFn(bufs, sizes, eps)
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	if n != 1 {
		t.Fatalf("received %d packets, want 1", n)
	}
	got := string(bufs[0][:sizes[0]])
	if got != "hello from c1" {
		t.Fatalf("received %q, want %q", got, "hello from c1")
	}

	// Verify the endpoint source is c1's port.
	recvEp := eps[0].(*Endpoint)
	if recvEp.src.Port() != port1 {
		t.Fatalf("src port = %d, want %d", recvEp.src.Port(), port1)
	}

	_ = port1
}

func TestEndpointMethods(t *testing.T) {
	ep := &Endpoint{
		src: netip.MustParseAddrPort("192.168.1.1:1234"),
		dst: netip.MustParseAddrPort("10.0.0.1:5678"),
	}

	if ep.SrcToString() != "192.168.1.1:1234" {
		t.Fatalf("SrcToString = %q", ep.SrcToString())
	}
	if ep.DstToString() != "10.0.0.1:5678" {
		t.Fatalf("DstToString = %q", ep.DstToString())
	}
	if ep.DstIP() != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("DstIP = %v", ep.DstIP())
	}
	if ep.SrcIP() != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("SrcIP = %v", ep.SrcIP())
	}

	ep.ClearSrc()
	if ep.SrcToString() != "" {
		t.Fatalf("after ClearSrc, SrcToString = %q", ep.SrcToString())
	}
}

func TestParseEndpoint(t *testing.T) {
	c := NewConn(Options{})

	ep, err := c.ParseEndpoint("1.2.3.4:51820")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	if ep.DstToString() != "1.2.3.4:51820" {
		t.Fatalf("DstToString = %q", ep.DstToString())
	}

	_, err = c.ParseEndpoint("not-an-endpoint")
	if err == nil {
		t.Fatal("expected error for bad endpoint")
	}
}

// --- Phase 3: Disco integration tests ---

// TestPeerMapDiscoKeyIndex tests the byDiscoKey index in peerMap.
func TestPeerMapDiscoKeyIndex(t *testing.T) {
	pm := newPeerMap()

	_, nodePub, _ := key.NewNode()
	_, discoPub, _ := key.NewDisco()

	ep := &Endpoint{
		nodeKey:  nodePub,
		discoKey: discoPub,
	}
	pm.SetPeer(nodePub, ep)

	// Lookup by disco key should work.
	pi, ok := pm.ByDiscoKey(discoPub)
	if !ok {
		t.Fatal("expected to find peer by disco key")
	}
	if pi.NodeKey != nodePub {
		t.Error("node key mismatch")
	}

	// Lookup by node key should also work.
	pi2, ok := pm.ByNodeKey(nodePub)
	if !ok {
		t.Fatal("expected to find peer by node key")
	}
	if pi2.Endpoint.discoKey != discoPub {
		t.Error("disco key mismatch in endpoint")
	}

	// Remove and verify both indexes are cleaned up.
	pm.RemovePeer(nodePub)
	_, ok = pm.ByDiscoKey(discoPub)
	if ok {
		t.Error("peer should be removed from disco key index")
	}
	_, ok = pm.ByNodeKey(nodePub)
	if ok {
		t.Error("peer should be removed from node key index")
	}
}

// TestPeerMapDiscoKeyUpdate tests updating a peer's disco key.
func TestPeerMapDiscoKeyUpdate(t *testing.T) {
	pm := newPeerMap()

	_, nodePub, _ := key.NewNode()
	_, discoPub1, _ := key.NewDisco()
	_, discoPub2, _ := key.NewDisco()

	// Set with first disco key.
	ep1 := &Endpoint{nodeKey: nodePub, discoKey: discoPub1}
	pm.SetPeer(nodePub, ep1)

	// Update with second disco key.
	ep2 := &Endpoint{nodeKey: nodePub, discoKey: discoPub2}
	pm.SetPeer(nodePub, ep2)

	// Old disco key should not find the peer.
	_, ok := pm.ByDiscoKey(discoPub1)
	if ok {
		t.Error("old disco key should be removed")
	}

	// New disco key should find the peer.
	pi, ok := pm.ByDiscoKey(discoPub2)
	if !ok {
		t.Fatal("expected to find peer by new disco key")
	}
	if pi.Endpoint.discoKey != discoPub2 {
		t.Error("disco key mismatch")
	}
}

// TestEndpointBestAddr tests the bestAddr state management.
func TestEndpointBestAddr(t *testing.T) {
	ep := &Endpoint{}

	// Initially no best addr.
	_, ok := ep.BestAddr()
	if ok {
		t.Error("expected no best addr initially")
	}

	// Set a best addr.
	addr := netip.MustParseAddrPort("203.0.113.42:51820")
	ep.SetBestAddr(addr)

	got, ok := ep.BestAddr()
	if !ok {
		t.Fatal("expected best addr to be valid")
	}
	if got != addr {
		t.Errorf("got %s, want %s", got, addr)
	}

	// HasDirectAddr should return true.
	if !ep.HasDirectAddr() {
		t.Error("HasDirectAddr should be true")
	}
}

// TestEndpointPongUpdates tests that Pong responses update bestAddr.
func TestEndpointPongUpdates(t *testing.T) {
	ep := &Endpoint{}

	// Add two candidate addresses.
	addr1 := netip.MustParseAddrPort("10.0.0.1:51820")
	addr2 := netip.MustParseAddrPort("192.168.1.1:51820")
	ep.NoteEndpointAddr(addr1)
	ep.NoteEndpointAddr(addr2)

	// Simulate pings.
	txID1 := disco.NewTxID()
	txID2 := disco.NewTxID()
	ep.AddSentPing(txID1, addr1, pingDiscovery)
	time.Sleep(10 * time.Millisecond)
	ep.AddSentPing(txID2, addr2, pingDiscovery)

	// Pong from addr1 (sent first, so higher latency if received last).
	time.Sleep(5 * time.Millisecond)
	lat1 := ep.NotePongFrom(addr1, txID1)
	t.Logf("addr1 latency: %v", lat1)

	// Verify bestAddr is addr1 (first reachable).
	ba, ok := ep.BestAddr()
	if !ok {
		t.Fatal("expected best addr")
	}
	if ba != addr1 {
		t.Errorf("best addr = %s, want %s", ba, addr1)
	}

	// Pong from addr2 with lower latency should update bestAddr.
	lat2 := ep.NotePongFrom(addr2, txID2)
	t.Logf("addr2 latency: %v", lat2)

	// addr2 was pinged after addr1, so its latency should be lower.
	ba, ok = ep.BestAddr()
	if !ok {
		t.Fatal("expected best addr after second pong")
	}
	// The bestAddr should be whichever has lower latency.
	t.Logf("best addr after both pongs: %s", ba)
}

// TestEndpointDiscoTraversalState tests the disco traversal state machine.
func TestEndpointDiscoTraversalState(t *testing.T) {
	ep := &Endpoint{}

	// Initially needs disco.
	if !ep.NeedsDisco() {
		t.Error("should need disco initially (no bestAddr)")
	}

	// Mark as started.
	ep.MarkDiscoStarted()
	if ep.NeedsDisco() {
		t.Error("should not need disco after marking started")
	}

	// Reset.
	ep.ResetDisco()
	if !ep.NeedsDisco() {
		t.Error("should need disco after reset")
	}

	// Set a bestAddr — should not need disco.
	ep.SetBestAddr(netip.MustParseAddrPort("1.2.3.4:5678"))
	if ep.NeedsDisco() {
		t.Error("should not need disco with valid bestAddr")
	}
}

// TestDiscoPacketDetection tests that disco packets are correctly identified
// and not forwarded to wireguard-go.
func TestDiscoPacketDetection(t *testing.T) {
	discoPrivA, discoPubA, _ := key.NewDisco()
	discoPrivB, discoPubB, _ := key.NewDisco()
	_, nodePubA, _ := key.NewNode()

	// Create a conn with disco enabled.
	c := NewConn(Options{
		DiscoPrivate: discoPrivB,
		DiscoPublic:  discoPubB,
		Logf:         t.Logf,
	})

	// Register peer A in the peer map.
	ep := &Endpoint{
		nodeKey:  nodePubA,
		discoKey: discoPubA,
	}
	c.peerMap.SetPeer(nodePubA, ep)

	// Create a disco ping from A to B.
	ping := disco.Ping{TxID: disco.NewTxID()}
	wire, err := disco.Seal(ping, discoPrivA, discoPubA, discoPubB)
	if err != nil {
		t.Fatal(err)
	}

	// handleDiscoPacket should return true (it's a disco packet).
	src := netip.MustParseAddrPort("10.0.0.1:51820")
	isDisco := c.handleDiscoPacket(wire, src)
	if !isDisco {
		t.Error("expected handleDiscoPacket to return true for disco packet")
	}

	// A regular WireGuard packet should return false.
	wgPacket := []byte{0x04, 0x00, 0x00, 0x00} // Type 4 = WG handshake init
	isDisco = c.handleDiscoPacket(wgPacket, src)
	if isDisco {
		t.Error("expected handleDiscoPacket to return false for WireGuard packet")
	}
}

// TestSetPeerDERPAndDisco tests setting both DERP and Disco for a peer.
func TestSetPeerDERPAndDisco(t *testing.T) {
	_, discoPub, _ := key.NewDisco()
	_, nodePub, _ := key.NewNode()

	c := NewConn(Options{Logf: t.Logf})
	c.SetPeerDERPAndDisco(nodePub, 1, discoPub)

	// Verify lookup by node key.
	pi, ok := c.peerMap.ByNodeKey(nodePub)
	if !ok {
		t.Fatal("peer not found by node key")
	}
	if pi.Endpoint.derpRegion != 1 {
		t.Errorf("DERP region = %d, want 1", pi.Endpoint.derpRegion)
	}
	if pi.Endpoint.discoKey != discoPub {
		t.Error("disco key mismatch")
	}

	// Verify lookup by disco key.
	pi2, ok := c.peerMap.ByDiscoKey(discoPub)
	if !ok {
		t.Fatal("peer not found by disco key")
	}
	if pi2.NodeKey != nodePub {
		t.Error("node key mismatch in disco index")
	}
}

// TestConnWithDiscoOptions tests creating a Conn with Disco options.
func TestConnWithDiscoOptions(t *testing.T) {
	discoPriv, discoPub, _ := key.NewDisco()
	nodePriv, _, _ := key.NewNode()

	c := NewConn(Options{
		PrivateKey:   nodePriv,
		DiscoPrivate: discoPriv,
		DiscoPublic:  discoPub,
		Logf:         t.Logf,
	})

	if c.discoState == nil {
		t.Fatal("disco state should be initialized")
	}
	if c.discoState.discoPublic != discoPub {
		t.Error("disco public key mismatch")
	}
	if c.derpState == nil {
		t.Fatal("derp state should be initialized")
	}
}
