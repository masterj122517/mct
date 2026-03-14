// Package coord — server.go implements the coordination server.
//
// The server provides:
//   - REST API for node registration, network creation/deletion, DERP map
//   - WebSocket long-connection for real-time topology push
//   - Virtual IP allocator (auto-assign within CIDR)
//   - In-memory state (no persistent storage for now)
//   - Simple token-based authentication
package coord

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"nhooyr.io/websocket"
	"nhooyr.io/websocket/wsjson"

	"github.com/mct-joken/mct/pkg/derp"
	"github.com/mct-joken/mct/pkg/key"
)

// Server is the MCT coordination server.
type Server struct {
	mu       sync.Mutex
	networks map[string]*network      // networkID -> network
	nodes    map[key.NodePublic]*node // nodeKey -> node
	nodeByID map[string]*node         // nodeID -> node
	derpMap  *derp.DERPMap            // global DERP map
	token    string                   // auth token (empty = no auth)
	logf     func(format string, args ...any)
}

// network is an in-memory virtual network.
type network struct {
	id      string
	name    string
	cidr    netip.Prefix
	nodes   map[key.NodePublic]*node // nodes in this network
	nextIP  netip.Addr               // next IP to allocate
	usedIPs map[netip.Addr]bool      // allocated IPs
}

// node is an in-memory registered node.
type node struct {
	id         string
	nodeKey    key.NodePublic
	discoKey   key.DiscoPublic
	endpoints  []netip.AddrPort
	derpRegion int
	os         string
	hostname   string
	networkID  string
	virtualIP  netip.Prefix
	online     bool
	lastSeen   time.Time

	// WebSocket subscriber for real-time updates.
	// nil if the node is not currently connected via WebSocket.
	wsConn *websocket.Conn
	wsCtx  context.Context
}

// ServerConfig configures the coordination server.
type ServerConfig struct {
	// Token is the authentication token. Empty means no auth.
	Token string

	// DERPMap is the initial DERP map to distribute.
	DERPMap *derp.DERPMap

	// Logf is the logging function.
	Logf func(format string, args ...any)
}

// NewServer creates a new coordination server.
func NewServer(cfg ServerConfig) *Server {
	logf := cfg.Logf
	if logf == nil {
		logf = log.Printf
	}
	return &Server{
		networks: make(map[string]*network),
		nodes:    make(map[key.NodePublic]*node),
		nodeByID: make(map[string]*node),
		derpMap:  cfg.DERPMap,
		token:    cfg.Token,
		logf:     logf,
	}
}

// Handler returns the HTTP handler for the coordination server.
// Mount this on your HTTP server.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/register", s.handleRegister)
	mux.HandleFunc("/api/v1/network", s.handleNetwork)
	mux.HandleFunc("/api/v1/network/", s.handleNetworkByID)
	mux.HandleFunc("/api/v1/sync", s.handleSync)
	mux.HandleFunc("/api/v1/derp-map", s.handleDERPMap)
	return mux
}

// ListenAndServe starts the coordination server on the given address.
func (s *Server) ListenAndServe(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("coord: listen: %w", err)
	}
	s.logf("coord: listening on %s", ln.Addr())
	srv := &http.Server{Handler: s.Handler()}
	return srv.Serve(ln)
}

// SetDERPMap updates the global DERP map and pushes it to all connected nodes.
func (s *Server) SetDERPMap(dm *derp.DERPMap) {
	s.mu.Lock()
	s.derpMap = dm
	// Collect all online nodes to notify.
	var toNotify []*node
	for _, n := range s.nodes {
		if n.online && n.wsConn != nil {
			toNotify = append(toNotify, n)
		}
	}
	s.mu.Unlock()

	// Push DERP map update to all connected nodes.
	msg := SyncMessage{
		Type:    SyncDERPMapUpdate,
		DERPMap: dm,
	}
	for _, n := range toNotify {
		s.sendSyncMessage(n, msg)
	}
}

// --- HTTP handlers ---

// handleRegister handles POST /api/v1/register — node registration.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var reg NodeRegistration
	if err := json.NewDecoder(r.Body).Decode(&reg); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Auth check.
	if !s.checkAuth(reg.Token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if reg.NodeKey.IsZero() {
		http.Error(w, "node_key required", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Check if node already registered — update it.
	existing, alreadyRegistered := s.nodes[reg.NodeKey]
	if alreadyRegistered {
		// Update existing node.
		existing.discoKey = reg.DiscoKey
		existing.endpoints = reg.Endpoints
		existing.derpRegion = reg.DERPRegion
		existing.os = reg.OS
		existing.hostname = reg.Hostname
		existing.online = true
		existing.lastSeen = time.Now()

		// If changing network, handle that.
		if reg.NetworkID != "" && reg.NetworkID != existing.networkID {
			s.moveNodeToNetworkLocked(existing, reg.NetworkID)
		}

		resp := NodeRegistrationResponse{
			NodeID:    existing.id,
			VirtualIP: existing.virtualIP,
			NetworkID: existing.networkID,
		}
		s.logf("coord: node re-registered: %s (%s) in network %s",
			existing.hostname, existing.nodeKey.Hex()[:16], existing.networkID)

		// Notify other nodes in the network.
		go s.broadcastPeerUpdate(existing)

		writeJSON(w, http.StatusOK, resp)
		return
	}

	// New registration.
	networkID := reg.NetworkID
	if networkID == "" {
		// Auto-assign to first network, or create default.
		networkID = s.getOrCreateDefaultNetworkLocked()
	}

	net, ok := s.networks[networkID]
	if !ok {
		http.Error(w, "network not found: "+networkID, http.StatusNotFound)
		return
	}

	// Allocate virtual IP.
	vip, err := s.allocateIPLocked(net)
	if err != nil {
		http.Error(w, "IP allocation failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	nodeID := generateID()
	n := &node{
		id:         nodeID,
		nodeKey:    reg.NodeKey,
		discoKey:   reg.DiscoKey,
		endpoints:  reg.Endpoints,
		derpRegion: reg.DERPRegion,
		os:         reg.OS,
		hostname:   reg.Hostname,
		networkID:  networkID,
		virtualIP:  vip,
		online:     true,
		lastSeen:   time.Now(),
	}

	s.nodes[reg.NodeKey] = n
	s.nodeByID[nodeID] = n
	net.nodes[reg.NodeKey] = n

	resp := NodeRegistrationResponse{
		NodeID:    nodeID,
		VirtualIP: vip,
		NetworkID: networkID,
	}

	s.logf("coord: node registered: %s (%s) -> %s in network %s",
		n.hostname, n.nodeKey.Hex()[:16], vip.Addr(), networkID)

	// Notify other nodes in the network.
	go s.broadcastPeerJoined(n)

	writeJSON(w, http.StatusOK, resp)
}

// handleNetwork handles POST /api/v1/network — create a network.
func (s *Server) handleNetwork(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req CreateNetworkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if !s.checkAuth(req.Token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if !req.CIDR.IsValid() {
		http.Error(w, "invalid CIDR", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	netID := generateID()
	net := &network{
		id:      netID,
		name:    req.Name,
		cidr:    req.CIDR,
		nodes:   make(map[key.NodePublic]*node),
		nextIP:  req.CIDR.Addr().Next(), // Skip the network address.
		usedIPs: make(map[netip.Addr]bool),
	}
	s.networks[netID] = net

	s.logf("coord: network created: %s (%s) CIDR %s", req.Name, netID, req.CIDR)

	resp := CreateNetworkResponse{
		NetworkID: netID,
		Name:      req.Name,
		CIDR:      req.CIDR,
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleNetworkByID handles GET/DELETE /api/v1/network/{id}.
func (s *Server) handleNetworkByID(w http.ResponseWriter, r *http.Request) {
	// Extract network ID from URL.
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/network/")
	if path == "" || path == r.URL.Path {
		http.Error(w, "network ID required", http.StatusBadRequest)
		return
	}
	netID := path

	switch r.Method {
	case http.MethodGet:
		s.handleGetNetwork(w, netID)
	case http.MethodDelete:
		s.handleDeleteNetwork(w, r, netID)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleGetNetwork(w http.ResponseWriter, netID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	net, ok := s.networks[netID]
	if !ok {
		http.Error(w, "network not found", http.StatusNotFound)
		return
	}

	info := NetworkInfo{
		NetworkID: net.id,
		Name:      net.name,
		CIDR:      net.cidr,
		Nodes:     s.buildPeerListLocked(net, key.NodePublic{}),
		DERPMap:   s.derpMap,
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleDeleteNetwork(w http.ResponseWriter, r *http.Request, netID string) {
	if !s.checkAuthFromHeader(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	net, ok := s.networks[netID]
	if !ok {
		http.Error(w, "network not found", http.StatusNotFound)
		return
	}

	// Remove all nodes from this network.
	for nodeKey, n := range net.nodes {
		delete(s.nodes, nodeKey)
		delete(s.nodeByID, n.id)
	}
	delete(s.networks, netID)

	s.logf("coord: network deleted: %s", netID)
	w.WriteHeader(http.StatusNoContent)
}

// handleDERPMap handles GET /api/v1/derp-map.
func (s *Server) handleDERPMap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.mu.Lock()
	dm := s.derpMap
	s.mu.Unlock()

	if dm == nil {
		dm = &derp.DERPMap{Regions: map[int]*derp.DERPRegion{}}
	}
	writeJSON(w, http.StatusOK, dm)
}

// handleSync handles WS /api/v1/sync — WebSocket long connection.
func (s *Server) handleSync(w http.ResponseWriter, r *http.Request) {
	// Check auth from query parameter or header.
	token := r.URL.Query().Get("token")
	nodeKeyHex := r.URL.Query().Get("node_key")

	if s.token != "" && token != s.token {
		if !s.checkAuthFromHeader(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}

	if nodeKeyHex == "" {
		http.Error(w, "node_key query parameter required", http.StatusBadRequest)
		return
	}

	nodeKey, err := key.NodePublicFromHex(nodeKeyHex)
	if err != nil {
		http.Error(w, "invalid node_key: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Accept WebSocket upgrade.
	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Allow any origin for development.
	})
	if err != nil {
		s.logf("coord: websocket accept: %v", err)
		return
	}
	defer wsConn.Close(websocket.StatusNormalClosure, "")

	ctx := r.Context()

	s.mu.Lock()
	n, ok := s.nodes[nodeKey]
	if !ok {
		s.mu.Unlock()
		wsConn.Close(websocket.StatusPolicyViolation, "node not registered")
		return
	}
	n.wsConn = wsConn
	n.wsCtx = ctx
	n.online = true

	// Build and send the initial full network map.
	net, netOK := s.networks[n.networkID]
	var netMap *NetworkMap
	if netOK {
		netMap = s.buildNetworkMapLocked(n, net)
	}
	s.mu.Unlock()

	if netMap != nil {
		msg := SyncMessage{
			Type:       SyncFull,
			NetworkMap: netMap,
		}
		if err := wsjson.Write(ctx, wsConn, msg); err != nil {
			s.logf("coord: sync initial write: %v", err)
			return
		}
	}

	s.logf("coord: node connected via WebSocket: %s (%s)",
		n.hostname, nodeKey.Hex()[:16])

	// Read loop — process NodeUpdate messages from the client.
	for {
		var update NodeUpdate
		err := wsjson.Read(ctx, wsConn, &update)
		if err != nil {
			// Connection closed or error.
			break
		}
		s.handleNodeUpdate(n, update)
	}

	// Cleanup on disconnect.
	s.mu.Lock()
	n.wsConn = nil
	n.wsCtx = nil
	n.online = false
	n.lastSeen = time.Now()
	s.mu.Unlock()

	s.logf("coord: node disconnected: %s (%s)",
		n.hostname, nodeKey.Hex()[:16])

	// Notify peers that this node went offline.
	s.broadcastPeerLeft(n)
}

// --- internal ---

// handleNodeUpdate processes an update from a connected node.
func (s *Server) handleNodeUpdate(n *node, update NodeUpdate) {
	s.mu.Lock()
	defer s.mu.Unlock()

	changed := false

	if len(update.Endpoints) > 0 {
		n.endpoints = update.Endpoints
		changed = true
	}
	if update.DERPRegion > 0 {
		n.derpRegion = update.DERPRegion
		changed = true
	}
	if update.Offline {
		n.online = false
		n.lastSeen = time.Now()
		// Will be handled by the disconnect path.
		return
	}

	n.lastSeen = time.Now()

	if changed {
		go s.broadcastPeerUpdate(n)
	}
}

// buildNetworkMapLocked builds a NetworkMap for a node.
// Must be called with s.mu held.
func (s *Server) buildNetworkMapLocked(n *node, net *network) *NetworkMap {
	return &NetworkMap{
		NodeIP:  n.virtualIP,
		Peers:   s.buildPeerListLocked(net, n.nodeKey),
		DERPMap: s.derpMap,
	}
}

// buildPeerListLocked builds the peer list for a network, excluding the given node.
// Must be called with s.mu held.
func (s *Server) buildPeerListLocked(net *network, exclude key.NodePublic) []PeerInfo {
	var peers []PeerInfo
	for _, peer := range net.nodes {
		if peer.nodeKey == exclude {
			continue
		}
		peers = append(peers, PeerInfo{
			NodeKey:    peer.nodeKey,
			DiscoKey:   peer.discoKey,
			VirtualIP:  peer.virtualIP.Addr(),
			Endpoints:  peer.endpoints,
			DERPRegion: peer.derpRegion,
			Hostname:   peer.hostname,
			Online:     peer.online,
		})
	}
	return peers
}

// broadcastPeerJoined notifies all online nodes in the network that a new peer joined.
func (s *Server) broadcastPeerJoined(joined *node) {
	s.mu.Lock()
	net, ok := s.networks[joined.networkID]
	if !ok {
		s.mu.Unlock()
		return
	}

	pi := PeerInfo{
		NodeKey:    joined.nodeKey,
		DiscoKey:   joined.discoKey,
		VirtualIP:  joined.virtualIP.Addr(),
		Endpoints:  joined.endpoints,
		DERPRegion: joined.derpRegion,
		Hostname:   joined.hostname,
		Online:     true,
	}

	var toNotify []*node
	for _, peer := range net.nodes {
		if peer.nodeKey == joined.nodeKey {
			continue
		}
		if peer.online && peer.wsConn != nil {
			toNotify = append(toNotify, peer)
		}
	}
	s.mu.Unlock()

	msg := SyncMessage{
		Type:       SyncPeerJoined,
		PeerJoined: &pi,
	}
	for _, peer := range toNotify {
		s.sendSyncMessage(peer, msg)
	}
}

// broadcastPeerLeft notifies all online nodes that a peer went offline.
func (s *Server) broadcastPeerLeft(left *node) {
	s.mu.Lock()
	net, ok := s.networks[left.networkID]
	if !ok {
		s.mu.Unlock()
		return
	}

	nk := left.nodeKey

	var toNotify []*node
	for _, peer := range net.nodes {
		if peer.nodeKey == left.nodeKey {
			continue
		}
		if peer.online && peer.wsConn != nil {
			toNotify = append(toNotify, peer)
		}
	}
	s.mu.Unlock()

	msg := SyncMessage{
		Type:     SyncPeerLeft,
		PeerLeft: &nk,
	}
	for _, peer := range toNotify {
		s.sendSyncMessage(peer, msg)
	}
}

// broadcastPeerUpdate sends a full network map update to all online nodes
// in the same network as the updated node.
func (s *Server) broadcastPeerUpdate(updated *node) {
	s.mu.Lock()
	net, ok := s.networks[updated.networkID]
	if !ok {
		s.mu.Unlock()
		return
	}

	var toNotify []*node
	for _, peer := range net.nodes {
		if peer.online && peer.wsConn != nil {
			toNotify = append(toNotify, peer)
		}
	}

	// Build individual maps for each peer (different NodeIP, excludes self).
	type notification struct {
		n   *node
		msg SyncMessage
	}
	var notifications []notification
	for _, peer := range toNotify {
		nm := s.buildNetworkMapLocked(peer, net)
		notifications = append(notifications, notification{
			n: peer,
			msg: SyncMessage{
				Type:       SyncUpdate,
				NetworkMap: nm,
			},
		})
	}
	s.mu.Unlock()

	for _, notif := range notifications {
		s.sendSyncMessage(notif.n, notif.msg)
	}
}

// sendSyncMessage sends a SyncMessage to a node via WebSocket.
func (s *Server) sendSyncMessage(n *node, msg SyncMessage) {
	if n.wsConn == nil || n.wsCtx == nil {
		return
	}
	ctx, cancel := context.WithTimeout(n.wsCtx, 5*time.Second)
	defer cancel()
	if err := wsjson.Write(ctx, n.wsConn, msg); err != nil {
		s.logf("coord: send sync to %s: %v", n.hostname, err)
	}
}

// allocateIPLocked allocates the next available IP in the network's CIDR.
// Must be called with s.mu held.
func (s *Server) allocateIPLocked(net *network) (netip.Prefix, error) {
	broadcast := broadcastAddr(net.cidr)

	// Find the next unused IP in the CIDR range.
	ip := net.nextIP
	for i := 0; i < 65534; i++ { // Max /16 worth of IPs.
		if !net.cidr.Contains(ip) {
			return netip.Prefix{}, fmt.Errorf("IP range exhausted for network %s", net.id)
		}
		// Skip broadcast address for IPv4 prefixes shorter than /31.
		if net.cidr.Bits() < 31 && ip == broadcast {
			ip = ip.Next()
			continue
		}
		if !net.usedIPs[ip] {
			net.usedIPs[ip] = true
			net.nextIP = ip.Next()
			bits := net.cidr.Bits()
			return netip.PrefixFrom(ip, bits), nil
		}
		ip = ip.Next()
	}
	return netip.Prefix{}, fmt.Errorf("IP range exhausted for network %s", net.id)
}

// broadcastAddr returns the broadcast address for a CIDR prefix.
// For example, 10.99.0.0/28 → 10.99.0.15.
func broadcastAddr(prefix netip.Prefix) netip.Addr {
	addr := prefix.Addr()
	if addr.Is4() {
		a4 := addr.As4()
		bits := prefix.Bits()
		// Set host bits to 1.
		for i := bits; i < 32; i++ {
			byteIdx := i / 8
			bitIdx := 7 - (i % 8)
			a4[byteIdx] |= 1 << bitIdx
		}
		return netip.AddrFrom4(a4)
	}
	// IPv6: not commonly needed, but handle it.
	a16 := addr.As16()
	bits := prefix.Bits()
	for i := bits; i < 128; i++ {
		byteIdx := i / 8
		bitIdx := 7 - (i % 8)
		a16[byteIdx] |= 1 << bitIdx
	}
	return netip.AddrFrom16(a16)
}

// getOrCreateDefaultNetworkLocked returns the default network ID,
// creating it if it doesn't exist.
// Must be called with s.mu held.
func (s *Server) getOrCreateDefaultNetworkLocked() string {
	// Return first network if one exists.
	for id := range s.networks {
		return id
	}

	// Create default network.
	cidr := netip.MustParsePrefix("10.100.0.0/24")
	netID := generateID()
	net := &network{
		id:      netID,
		name:    "default",
		cidr:    cidr,
		nodes:   make(map[key.NodePublic]*node),
		nextIP:  cidr.Addr().Next(),
		usedIPs: make(map[netip.Addr]bool),
	}
	s.networks[netID] = net
	s.logf("coord: created default network %s (%s)", netID, cidr)
	return netID
}

// moveNodeToNetworkLocked moves a node to a different network.
// Must be called with s.mu held.
func (s *Server) moveNodeToNetworkLocked(n *node, newNetworkID string) {
	// Remove from old network.
	if oldNet, ok := s.networks[n.networkID]; ok {
		delete(oldNet.nodes, n.nodeKey)
		if n.virtualIP.IsValid() {
			delete(oldNet.usedIPs, n.virtualIP.Addr())
		}
	}

	// Add to new network.
	newNet, ok := s.networks[newNetworkID]
	if !ok {
		return
	}

	vip, err := s.allocateIPLocked(newNet)
	if err != nil {
		s.logf("coord: failed to allocate IP for node move: %v", err)
		return
	}

	n.networkID = newNetworkID
	n.virtualIP = vip
	newNet.nodes[n.nodeKey] = n
}

// checkAuth verifies the authentication token.
func (s *Server) checkAuth(token string) bool {
	if s.token == "" {
		return true // No auth configured.
	}
	return token == s.token
}

// checkAuthFromHeader checks the Authorization header.
func (s *Server) checkAuthFromHeader(r *http.Request) bool {
	if s.token == "" {
		return true
	}
	auth := r.Header.Get("Authorization")
	return strings.TrimPrefix(auth, "Bearer ") == s.token
}

// --- helpers ---

// generateID generates a random 16-byte hex ID.
func generateID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// writeJSON writes a JSON response with the given status code.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("coord: write json: %v", err)
	}
}
