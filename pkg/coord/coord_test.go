package coord

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"nhooyr.io/websocket"
	"nhooyr.io/websocket/wsjson"

	"github.com/mct-joken/mct/pkg/derp"
	"github.com/mct-joken/mct/pkg/key"
)

// testServer creates a test coordination server on a random port.
func testServer(t *testing.T, token string) (*Server, *httptest.Server) {
	t.Helper()
	dm := &derp.DERPMap{
		Regions: map[int]*derp.DERPRegion{
			1: {
				RegionID:   1,
				RegionCode: "test",
				RegionName: "Test Region",
				Nodes: []*derp.DERPNode{
					{Name: "test1", RegionID: 1, HostName: "derp.test", DERPPort: 443},
				},
			},
		},
	}
	srv := NewServer(ServerConfig{
		Token:   token,
		DERPMap: dm,
		Logf:    t.Logf,
	})
	ts := httptest.NewServer(srv.Handler())
	return srv, ts
}

// genTestKeys generates a test key pair.
func genTestKeys(t *testing.T) *key.State {
	t.Helper()
	s, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCreateNetwork(t *testing.T) {
	_, ts := testServer(t, "")
	defer ts.Close()

	req := CreateNetworkRequest{
		Name: "testnet",
		CIDR: netip.MustParsePrefix("10.200.0.0/24"),
	}
	body, _ := json.Marshal(req)

	resp, err := http.Post(ts.URL+"/api/v1/network", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var netResp CreateNetworkResponse
	if err := json.NewDecoder(resp.Body).Decode(&netResp); err != nil {
		t.Fatal(err)
	}

	if netResp.Name != "testnet" {
		t.Errorf("name = %q, want %q", netResp.Name, "testnet")
	}
	if netResp.CIDR != netip.MustParsePrefix("10.200.0.0/24") {
		t.Errorf("cidr = %v, want 10.200.0.0/24", netResp.CIDR)
	}
	if netResp.NetworkID == "" {
		t.Error("expected non-empty network ID")
	}
}

func TestRegisterNode(t *testing.T) {
	_, ts := testServer(t, "")
	defer ts.Close()

	keys := genTestKeys(t)

	reg := NodeRegistration{
		NodeKey:    keys.NodePublic,
		DiscoKey:   keys.DiscoPublic,
		Endpoints:  []netip.AddrPort{netip.MustParseAddrPort("1.2.3.4:51820")},
		DERPRegion: 1,
		OS:         "test",
		Hostname:   "node1",
	}
	body, _ := json.Marshal(reg)

	resp, err := http.Post(ts.URL+"/api/v1/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var regResp NodeRegistrationResponse
	if err := json.NewDecoder(resp.Body).Decode(&regResp); err != nil {
		t.Fatal(err)
	}

	if regResp.NodeID == "" {
		t.Error("expected non-empty node ID")
	}
	if !regResp.VirtualIP.IsValid() {
		t.Error("expected valid virtual IP")
	}
	if regResp.NetworkID == "" {
		t.Error("expected non-empty network ID")
	}

	t.Logf("node registered: ID=%s, IP=%s, network=%s",
		regResp.NodeID, regResp.VirtualIP.Addr(), regResp.NetworkID)
}

func TestRegisterMultipleNodes(t *testing.T) {
	_, ts := testServer(t, "")
	defer ts.Close()

	// Register 3 nodes and verify they get different IPs.
	var ips []netip.Addr
	for i := 0; i < 3; i++ {
		keys := genTestKeys(t)
		reg := NodeRegistration{
			NodeKey:    keys.NodePublic,
			DiscoKey:   keys.DiscoPublic,
			DERPRegion: 1,
			OS:         "test",
			Hostname:   "node" + string(rune('1'+i)),
		}
		body, _ := json.Marshal(reg)

		resp, err := http.Post(ts.URL+"/api/v1/register", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}

		var regResp NodeRegistrationResponse
		if err := json.NewDecoder(resp.Body).Decode(&regResp); err != nil {
			resp.Body.Close()
			t.Fatal(err)
		}
		resp.Body.Close()

		for _, prev := range ips {
			if prev == regResp.VirtualIP.Addr() {
				t.Fatalf("duplicate IP assigned: %v", regResp.VirtualIP.Addr())
			}
		}
		ips = append(ips, regResp.VirtualIP.Addr())
	}

	t.Logf("3 nodes registered with IPs: %v", ips)
}

func TestRegisterWithAuth(t *testing.T) {
	_, ts := testServer(t, "secret123")
	defer ts.Close()

	keys := genTestKeys(t)

	// Without token — should fail.
	reg := NodeRegistration{
		NodeKey:  keys.NodePublic,
		DiscoKey: keys.DiscoPublic,
		Hostname: "node1",
	}
	body, _ := json.Marshal(reg)

	resp, err := http.Post(ts.URL+"/api/v1/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// With correct token — should succeed.
	reg.Token = "secret123"
	body, _ = json.Marshal(reg)

	resp, err = http.Post(ts.URL+"/api/v1/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with correct token, got %d", resp.StatusCode)
	}
}

func TestGetNetwork(t *testing.T) {
	_, ts := testServer(t, "")
	defer ts.Close()

	// Create a network.
	createReq := CreateNetworkRequest{
		Name: "mynet",
		CIDR: netip.MustParsePrefix("10.50.0.0/24"),
	}
	body, _ := json.Marshal(createReq)
	resp, err := http.Post(ts.URL+"/api/v1/network", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var createResp CreateNetworkResponse
	json.NewDecoder(resp.Body).Decode(&createResp)
	resp.Body.Close()

	// Register a node in that network.
	keys := genTestKeys(t)
	reg := NodeRegistration{
		NodeKey:   keys.NodePublic,
		DiscoKey:  keys.DiscoPublic,
		Hostname:  "node1",
		NetworkID: createResp.NetworkID,
	}
	body, _ = json.Marshal(reg)
	resp, err = http.Post(ts.URL+"/api/v1/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// Get network info.
	resp, err = http.Get(ts.URL + "/api/v1/network/" + createResp.NetworkID)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var netInfo NetworkInfo
	if err := json.NewDecoder(resp.Body).Decode(&netInfo); err != nil {
		t.Fatal(err)
	}

	if netInfo.Name != "mynet" {
		t.Errorf("name = %q, want %q", netInfo.Name, "mynet")
	}
	if len(netInfo.Nodes) != 1 {
		t.Errorf("nodes = %d, want 1", len(netInfo.Nodes))
	}
	if netInfo.DERPMap == nil {
		t.Error("expected DERP map in network info")
	}
}

func TestDeleteNetwork(t *testing.T) {
	_, ts := testServer(t, "")
	defer ts.Close()

	// Create a network.
	createReq := CreateNetworkRequest{
		Name: "deleteme",
		CIDR: netip.MustParsePrefix("10.50.0.0/24"),
	}
	body, _ := json.Marshal(createReq)
	resp, err := http.Post(ts.URL+"/api/v1/network", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var createResp CreateNetworkResponse
	json.NewDecoder(resp.Body).Decode(&createResp)
	resp.Body.Close()

	// Delete the network.
	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/network/"+createResp.NetworkID, nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", resp.StatusCode)
	}

	// Verify it's gone.
	resp, err = http.Get(ts.URL + "/api/v1/network/" + createResp.NetworkID)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after deletion, got %d", resp.StatusCode)
	}
}

func TestGetDERPMap(t *testing.T) {
	_, ts := testServer(t, "")
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/v1/derp-map")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var dm derp.DERPMap
	if err := json.NewDecoder(resp.Body).Decode(&dm); err != nil {
		t.Fatal(err)
	}

	if len(dm.Regions) != 1 {
		t.Fatalf("expected 1 region, got %d", len(dm.Regions))
	}
	if dm.Regions[1].RegionCode != "test" {
		t.Errorf("region code = %q, want %q", dm.Regions[1].RegionCode, "test")
	}
}

func TestReRegisterNode(t *testing.T) {
	_, ts := testServer(t, "")
	defer ts.Close()

	keys := genTestKeys(t)

	// First registration.
	reg := NodeRegistration{
		NodeKey:    keys.NodePublic,
		DiscoKey:   keys.DiscoPublic,
		DERPRegion: 1,
		Hostname:   "node1",
	}
	body, _ := json.Marshal(reg)
	resp, err := http.Post(ts.URL+"/api/v1/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var firstResp NodeRegistrationResponse
	json.NewDecoder(resp.Body).Decode(&firstResp)
	resp.Body.Close()

	// Re-register with updated endpoints.
	reg.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("5.6.7.8:51820")}
	reg.DERPRegion = 2
	body, _ = json.Marshal(reg)
	resp, err = http.Post(ts.URL+"/api/v1/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var secondResp NodeRegistrationResponse
	json.NewDecoder(resp.Body).Decode(&secondResp)
	resp.Body.Close()

	// Should keep the same node ID and IP.
	if secondResp.NodeID != firstResp.NodeID {
		t.Errorf("node ID changed: %s -> %s", firstResp.NodeID, secondResp.NodeID)
	}
	if secondResp.VirtualIP != firstResp.VirtualIP {
		t.Errorf("IP changed: %v -> %v", firstResp.VirtualIP, secondResp.VirtualIP)
	}
}

func TestWebSocketSync(t *testing.T) {
	_, ts := testServer(t, "")
	defer ts.Close()

	// Register node1.
	keys1 := genTestKeys(t)
	reg1 := NodeRegistration{
		NodeKey:    keys1.NodePublic,
		DiscoKey:   keys1.DiscoPublic,
		DERPRegion: 1,
		Hostname:   "node1",
	}
	body, _ := json.Marshal(reg1)
	resp, err := http.Post(ts.URL+"/api/v1/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var regResp1 NodeRegistrationResponse
	json.NewDecoder(resp.Body).Decode(&regResp1)
	resp.Body.Close()

	// Connect node1 via WebSocket.
	wsURL := "ws" + ts.URL[4:] + "/api/v1/sync?node_key=" + keys1.NodePublic.Hex()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ws, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")

	// Should receive initial full sync.
	var msg SyncMessage
	if err := wsjson.Read(ctx, ws, &msg); err != nil {
		t.Fatal(err)
	}

	if msg.Type != SyncFull {
		t.Fatalf("expected SyncFull, got %s", msg.Type)
	}
	if msg.NetworkMap == nil {
		t.Fatal("expected non-nil NetworkMap")
	}
	if !msg.NetworkMap.NodeIP.IsValid() {
		t.Error("expected valid NodeIP in NetworkMap")
	}
	if msg.NetworkMap.DERPMap == nil {
		t.Error("expected DERP map in initial sync")
	}

	t.Logf("WebSocket sync: received initial map with %d peers, IP %s",
		len(msg.NetworkMap.Peers), msg.NetworkMap.NodeIP.Addr())

	// Now register node2 — node1 should receive an update.
	keys2 := genTestKeys(t)
	reg2 := NodeRegistration{
		NodeKey:    keys2.NodePublic,
		DiscoKey:   keys2.DiscoPublic,
		DERPRegion: 1,
		Hostname:   "node2",
		NetworkID:  regResp1.NetworkID,
	}
	body, _ = json.Marshal(reg2)
	resp, err = http.Post(ts.URL+"/api/v1/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// Node1 should receive a peer_joined and then an update message.
	// Read messages until we get one with peers.
	var gotUpdate bool
	for i := 0; i < 5; i++ {
		readCtx, readCancel := context.WithTimeout(ctx, 3*time.Second)
		err := wsjson.Read(readCtx, ws, &msg)
		readCancel()
		if err != nil {
			break
		}
		if msg.Type == SyncPeerJoined {
			if msg.PeerJoined == nil {
				t.Error("expected PeerJoined info")
			} else if msg.PeerJoined.Hostname != "node2" {
				t.Errorf("expected node2, got %s", msg.PeerJoined.Hostname)
			}
			gotUpdate = true
			break
		}
		if msg.Type == SyncUpdate && msg.NetworkMap != nil && len(msg.NetworkMap.Peers) > 0 {
			gotUpdate = true
			break
		}
	}

	if !gotUpdate {
		t.Error("node1 did not receive update after node2 joined")
	}
}

func TestClientRegisterAndSync(t *testing.T) {
	_, ts := testServer(t, "")
	defer ts.Close()

	keys := genTestKeys(t)

	var receivedMap *NetworkMap
	var mapMu sync.Mutex
	mapCh := make(chan struct{}, 1)

	client := NewClient(ClientConfig{
		ServerURL: ts.URL,
		Keys:      keys,
		Hostname:  "client1",
		OS:        "test",
		OnNetworkMap: func(nm *NetworkMap) {
			mapMu.Lock()
			receivedMap = nm
			mapMu.Unlock()
			select {
			case mapCh <- struct{}{}:
			default:
			}
		},
		Logf: t.Logf,
	})
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Register.
	regResp, err := client.Register(ctx,
		[]netip.AddrPort{netip.MustParseAddrPort("1.2.3.4:51820")},
		1, "")
	if err != nil {
		t.Fatal(err)
	}

	if regResp.NodeID == "" {
		t.Error("expected non-empty node ID")
	}
	if !regResp.VirtualIP.IsValid() {
		t.Error("expected valid virtual IP")
	}

	// Start sync.
	if err := client.StartSync(ctx); err != nil {
		t.Fatal(err)
	}

	// Wait for initial map.
	select {
	case <-mapCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for initial network map")
	}

	mapMu.Lock()
	nm := receivedMap
	mapMu.Unlock()

	if nm == nil {
		t.Fatal("expected non-nil network map")
	}
	if !nm.NodeIP.IsValid() {
		t.Error("expected valid NodeIP in received map")
	}

	t.Logf("client received map: IP=%s, peers=%d", nm.NodeIP.Addr(), len(nm.Peers))
}

func TestIPAllocation(t *testing.T) {
	srv := NewServer(ServerConfig{Logf: t.Logf})

	// Create a small /28 network (14 usable IPs).
	cidr := netip.MustParsePrefix("10.99.0.0/28")
	net := &network{
		id:      "test",
		name:    "test",
		cidr:    cidr,
		nodes:   make(map[key.NodePublic]*node),
		nextIP:  cidr.Addr().Next(),
		usedIPs: make(map[netip.Addr]bool),
	}

	// Allocate IPs and verify they're in the CIDR and unique.
	seen := make(map[netip.Addr]bool)
	for i := 0; i < 14; i++ {
		srv.mu.Lock()
		ip, err := srv.allocateIPLocked(net)
		srv.mu.Unlock()
		if err != nil {
			t.Fatalf("allocation %d: %v", i, err)
		}
		if !cidr.Contains(ip.Addr()) {
			t.Errorf("allocated IP %s not in CIDR %s", ip.Addr(), cidr)
		}
		if seen[ip.Addr()] {
			t.Errorf("duplicate IP allocated: %s", ip.Addr())
		}
		seen[ip.Addr()] = true
	}

	// Next allocation should fail (pool exhausted).
	srv.mu.Lock()
	_, err := srv.allocateIPLocked(net)
	srv.mu.Unlock()
	if err == nil {
		t.Error("expected error on exhausted IP pool")
	}

	t.Logf("allocated %d IPs from /28, exhaustion error: %v", len(seen), err)
}

func TestWebSocketUnregisteredNode(t *testing.T) {
	_, ts := testServer(t, "")
	defer ts.Close()

	// Try to connect via WebSocket without registering first.
	keys := genTestKeys(t)
	wsURL := "ws" + ts.URL[4:] + "/api/v1/sync?node_key=" + keys.NodePublic.Hex()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ws, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		// Connection refused is acceptable.
		t.Logf("unregistered node connection failed (expected): %v", err)
		return
	}

	// If connection succeeded, it should be closed by the server quickly.
	var msg SyncMessage
	err = wsjson.Read(ctx, ws, &msg)
	ws.Close(websocket.StatusNormalClosure, "")
	if err == nil {
		t.Error("expected error reading from unregistered WebSocket")
	}
}

func TestMethodNotAllowed(t *testing.T) {
	_, ts := testServer(t, "")
	defer ts.Close()

	// GET on /api/v1/register should fail.
	resp, err := http.Get(ts.URL + "/api/v1/register")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", resp.StatusCode)
	}

	// POST on /api/v1/derp-map should fail.
	resp, err = http.Post(ts.URL+"/api/v1/derp-map", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", resp.StatusCode)
	}
}

// ensure net import is used (for interface compliance).
var _ net.Listener
