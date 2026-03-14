// mct is the MCT virtual LAN node agent.
//
// It creates a WireGuard tunnel with magicsock for NAT traversal and DERP relay,
// connecting to a coordination server for automatic peer discovery and IP assignment.
//
// Quick start (auto mode — requires a running coordination server):
//
//	sudo mct
//
// Manual mode (direct peer-to-peer, no coordination server):
//
//	sudo mct --mode manual --peer-key <hex> --peer-endpoint <ip:port> --peer-ip <ip/mask> --local-ip <ip/mask>
//
// Show public keys:
//
//	mct --show-key
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/mct-joken/mct/pkg/config"
	"github.com/mct-joken/mct/pkg/coord"
	"github.com/mct-joken/mct/pkg/derp"
	"github.com/mct-joken/mct/pkg/engine"
	"github.com/mct-joken/mct/pkg/key"
	"github.com/mct-joken/mct/pkg/tundev"
)

func main() {
	var (
		// General flags.
		configPath = flag.String("config", "", "config file path (default: ~/.mct/config.toml)")
		keyPath    = flag.String("keys", "", "key file path (default: ~/.mct/keys.json)")
		showKey    = flag.Bool("show-key", false, "print public keys and exit")
		showStatus = flag.Bool("status", false, "show connection status and exit")
		mode       = flag.String("mode", "", "operation mode: 'auto' or 'manual' (overrides config)")

		// Auto mode flags (coordination server).
		coordServer = flag.String("coord-server", "", "coordination server URL (overrides config)")
		token       = flag.String("token", "", "auth token (overrides config)")
		networkID   = flag.String("network-id", "", "network ID to join (overrides config)")
		nodeName    = flag.String("node-name", "", "node name (overrides config)")

		// Manual mode flags (backward compatible with Phase 1-3).
		localIP    = flag.String("local-ip", "10.100.0.1/24", "local virtual IP with CIDR prefix")
		peerKey    = flag.String("peer-key", "", "peer's WireGuard public key (hex)")
		peerEP     = flag.String("peer-endpoint", "", "peer's UDP endpoint (ip:port)")
		peerIP     = flag.String("peer-ip", "", "peer's virtual IP with CIDR prefix")
		listenPort = flag.Uint("listen-port", 0, "WireGuard UDP listen port (0 = auto)")

		// Shared flags.
		tunName    = flag.String("tun", "", "TUN device name (auto if empty)")
		derpURL    = flag.String("derp-url", "", "DERP server URL")
		derpRegion = flag.Int("derp-region", 1, "DERP region ID")

		// Disco flags.
		peerDiscoKey = flag.String("peer-disco-key", "", "peer's Disco public key (hex)")
	)
	flag.Parse()

	logf := log.Printf

	// Handle --show-key (no privileges needed).
	if *showKey {
		handleShowKey(*keyPath, logf)
		return
	}

	// Load config file.
	cfgPath := *configPath
	if cfgPath == "" {
		var err error
		cfgPath, err = config.DefaultPath()
		if err != nil {
			log.Fatalf("config path: %v", err)
		}
	}

	cfg, err := config.LoadOrCreate(cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	// CLI flags override config file values.
	applyFlagOverrides(&cfg, *mode, *coordServer, *token, *networkID, *nodeName, *listenPort, *tunName, *derpRegion)

	// Load or generate keys.
	kp := *keyPath
	if kp == "" {
		kp, err = key.DefaultPath()
		if err != nil {
			log.Fatalf("key path: %v", err)
		}
	}

	keys, err := key.LoadOrGenerate(kp)
	if err != nil {
		log.Fatalf("keys: %v", err)
	}

	// Handle --status.
	if *showStatus {
		handleShowStatus(keys)
		return
	}

	// Check privileges.
	checkPrivileges(logf)

	logf("mct starting...")
	logf("node public key: %s", keys.NodePublic.Hex())
	logf("disco public key: %s", keys.DiscoPublic.Hex())
	logf("config: %s", cfgPath)

	switch cfg.Mode {
	case "auto":
		runAutoMode(cfg, keys, logf)
	case "manual":
		runManualMode(cfg, keys, *localIP, *peerKey, *peerEP, *peerIP, *peerDiscoKey, *derpURL, *derpRegion, logf)
	default:
		log.Fatalf("unknown mode: %q (use 'auto' or 'manual')", cfg.Mode)
	}
}

// runAutoMode runs with coordination server (Phase 4+5 flow).
func runAutoMode(cfg config.Config, keys *key.State, logf func(string, ...any)) {
	logf("mode: auto (coordination server: %s)", cfg.CoordServer)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Create coordination client.
	var eng *engine.Engine
	var coordClient *coord.Client

	coordClient = coord.NewClient(coord.ClientConfig{
		ServerURL: cfg.CoordServer,
		Token:     cfg.Token,
		Keys:      keys,
		Hostname:  cfg.NodeName,
		OS:        runtime.GOOS,
		OnNetworkMap: func(nm *coord.NetworkMap) {
			if eng == nil {
				return
			}
			handleNetworkMapUpdate(eng, nm, logf)
		},
		Logf: logf,
	})
	defer coordClient.Close()

	// Register with coordination server.
	logf("registering with coordination server...")
	regCtx, regCancel := context.WithTimeout(ctx, 15*time.Second)
	defer regCancel()

	regResp, err := coordClient.Register(regCtx, nil, cfg.DERPRegion, cfg.NetworkID)
	if err != nil {
		log.Fatalf("registration failed: %v", err)
	}
	logf("registered: node=%s, ip=%s, network=%s",
		regResp.NodeID, regResp.VirtualIP.Addr(), regResp.NetworkID)

	// Fetch DERP map from coordination server.
	logf("fetching DERP map...")
	derpMap, err := coordClient.FetchDERPMap(regCtx)
	if err != nil {
		logf("warning: could not fetch DERP map: %v (continuing without DERP)", err)
	}

	// Start the engine with assigned IP.
	logf("creating TUN device and WireGuard tunnel...")
	eng, err = engine.New(engine.Config{
		TUNName:    cfg.TUNName,
		MTU:        tundev.DefaultMTU,
		LocalIP:    regResp.VirtualIP,
		Keys:       keys,
		ListenPort: uint16(cfg.ListenPort),
		DERPMap:    derpMap,
		HomeRegion: cfg.DERPRegion,
		Logf:       logf,
	})
	if err != nil {
		log.Fatalf("engine: %v", err)
	}
	defer eng.Close()

	// Start WebSocket sync for real-time updates.
	logf("starting topology sync...")
	if err := coordClient.StartSync(ctx); err != nil {
		log.Fatalf("sync: %v", err)
	}

	// Display status.
	printStatus(regResp.VirtualIP, eng.TUNName(), cfg.CoordServer, regResp.NetworkID, derpMap)

	// Wait for signal.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	logf("")
	logf("shutting down...")

	// Graceful shutdown: notify coord server we're going offline.
	coordClient.NotifyOffline()
	time.Sleep(100 * time.Millisecond) // Brief pause to let the message send.

	coordClient.Close()
	eng.Close()
	logf("bye")
}

// runManualMode runs with manual peer configuration (backward compatible).
func runManualMode(cfg config.Config, keys *key.State, localIPStr, peerKeyStr, peerEPStr, peerIPStr, peerDiscoKeyStr, derpURLStr string, derpRegionInt int, logf func(string, ...any)) {
	logf("mode: manual")

	// Validate required flags.
	if peerKeyStr == "" || peerIPStr == "" {
		printManualUsage()
		os.Exit(1)
	}

	if peerEPStr == "" && derpURLStr == "" {
		fmt.Fprintf(os.Stderr, "ERROR: either --peer-endpoint or --derp-url must be provided\n\n")
		printManualUsage()
		os.Exit(1)
	}

	lip, err := netip.ParsePrefix(localIPStr)
	if err != nil {
		log.Fatalf("invalid --local-ip: %v", err)
	}

	pk, err := key.NodePublicFromHex(peerKeyStr)
	if err != nil {
		log.Fatalf("invalid --peer-key: %v", err)
	}

	pip, err := netip.ParsePrefix(peerIPStr)
	if err != nil {
		log.Fatalf("invalid --peer-ip: %v", err)
	}

	// Build DERP map.
	var derpMap *derp.DERPMap
	homeRegion := 0
	if derpURLStr != "" {
		derpMap = &derp.DERPMap{
			Regions: map[int]*derp.DERPRegion{
				derpRegionInt: {
					RegionID:   derpRegionInt,
					RegionCode: "dev",
					RegionName: "Dev Region",
					Nodes: []*derp.DERPNode{
						{
							Name:     "dev1",
							RegionID: derpRegionInt,
							HostName: extractHost(derpURLStr),
							DERPPort: extractPort(derpURLStr),
						},
					},
				},
			},
		}
		homeRegion = derpRegionInt
		logf("DERP enabled: region %d at %s", derpRegionInt, derpURLStr)
	}

	// Parse peer's Disco key.
	var peerDisco key.DiscoPublic
	if peerDiscoKeyStr != "" {
		peerDisco, err = key.DiscoPublicFromHex(peerDiscoKeyStr)
		if err != nil {
			log.Fatalf("invalid --peer-disco-key: %v", err)
		}
		logf("peer disco key: %s", peerDisco.Hex()[:16])
	}

	// Build peer config.
	peer := engine.PeerConfig{
		PublicKey:           pk,
		Endpoint:            peerEPStr,
		AllowedIPs:          []netip.Prefix{pip},
		PersistentKeepalive: 25,
		DiscoKey:            peerDisco,
	}
	if peerEPStr == "" && derpMap != nil {
		peer.DERPRegion = derpRegionInt
	}

	// Start engine.
	eng, err := engine.New(engine.Config{
		TUNName:    cfg.TUNName,
		MTU:        tundev.DefaultMTU,
		LocalIP:    lip,
		Keys:       keys,
		ListenPort: uint16(cfg.ListenPort),
		Peers:      []engine.PeerConfig{peer},
		DERPMap:    derpMap,
		HomeRegion: homeRegion,
		Logf:       logf,
	})
	if err != nil {
		log.Fatalf("engine: %v", err)
	}

	logf("mct running. virtual IP: %s, TUN: %s", lip.Addr(), eng.TUNName())
	logf("press Ctrl+C to stop")

	// Wait for signal.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	logf("shutting down...")
	eng.Close()
	logf("bye")
}

// handleNetworkMapUpdate applies a NetworkMap update to the engine.
func handleNetworkMapUpdate(eng *engine.Engine, nm *coord.NetworkMap, logf func(string, ...any)) {
	if nm == nil {
		return
	}

	// Convert coord.PeerInfo to engine.PeerConfig.
	var peers []engine.PeerConfig
	for _, p := range nm.Peers {
		if !p.Online {
			continue
		}
		pc := engine.PeerConfig{
			PublicKey:           p.NodeKey,
			DiscoKey:            p.DiscoKey,
			AllowedIPs:          []netip.Prefix{netip.PrefixFrom(p.VirtualIP, 32)},
			PersistentKeepalive: 25,
			DERPRegion:          p.DERPRegion,
		}
		// If peer has endpoints, use the first one.
		if len(p.Endpoints) > 0 {
			pc.Endpoint = p.Endpoints[0].String()
		}
		peers = append(peers, pc)
	}

	if err := eng.Reconfig(peers, nm.DERPMap); err != nil {
		logf("reconfig error: %v", err)
	} else {
		logf("topology updated: %d online peers", len(peers))
		for _, p := range nm.Peers {
			if p.Online {
				status := "direct"
				if len(p.Endpoints) == 0 {
					status = "DERP"
				}
				logf("  peer: %s (%s) %s [%s]",
					p.Hostname, p.VirtualIP, p.NodeKey.Hex()[:16], status)
			}
		}
	}
}

// handleShowKey prints public keys and exits.
func handleShowKey(keyPath string, logf func(string, ...any)) {
	kp := keyPath
	if kp == "" {
		var err error
		kp, err = key.DefaultPath()
		if err != nil {
			log.Fatalf("key path: %v", err)
		}
	}

	keys, err := key.LoadOrGenerate(kp)
	if err != nil {
		log.Fatalf("keys: %v", err)
	}

	fmt.Printf("Node Public Key:  %s\n", keys.NodePublic.Hex())
	fmt.Printf("Disco Public Key: %s\n", keys.DiscoPublic.Hex())
}

// handleShowStatus displays current node status.
func handleShowStatus(keys *key.State) {
	fmt.Println("MCT Node Status")
	fmt.Println("================")
	fmt.Printf("Node Key:  %s\n", keys.NodePublic.Hex())
	fmt.Printf("Disco Key: %s\n", keys.DiscoPublic.Hex())
	fmt.Printf("OS:        %s/%s\n", runtime.GOOS, runtime.GOARCH)
	hostname, _ := os.Hostname()
	fmt.Printf("Hostname:  %s\n", hostname)
	// TODO: Show connected peers, virtual IP, latency when engine is running.
	fmt.Println("\nNote: Full status requires a running mct instance.")
}

// printStatus prints the startup status summary.
func printStatus(vip netip.Prefix, tunName, coordServer, networkID string, dm *derp.DERPMap) {
	fmt.Println()
	fmt.Println("=== MCT Running ===")
	fmt.Printf("  Virtual IP:   %s\n", vip.Addr())
	fmt.Printf("  TUN Device:   %s\n", tunName)
	fmt.Printf("  Coord Server: %s\n", coordServer)
	fmt.Printf("  Network:      %s\n", networkID)
	if dm != nil {
		fmt.Printf("  DERP Regions: %d\n", len(dm.Regions))
	}
	fmt.Println("  Press Ctrl+C to stop")
	fmt.Println()
}

// applyFlagOverrides applies CLI flag values over config file values.
func applyFlagOverrides(cfg *config.Config, mode, coordServer, token, networkID, nodeName string, listenPort uint, tunName string, derpRegion int) {
	if mode != "" {
		cfg.Mode = mode
	}
	if coordServer != "" {
		cfg.CoordServer = coordServer
	}
	if token != "" {
		cfg.Token = token
	}
	if networkID != "" {
		cfg.NetworkID = networkID
	}
	if nodeName != "" {
		cfg.NodeName = nodeName
	}
	if listenPort > 0 {
		cfg.ListenPort = int(listenPort)
	}
	if tunName != "" {
		cfg.TUNName = tunName
	}
	if derpRegion > 0 {
		cfg.DERPRegion = derpRegion
	}
}

// checkPrivileges verifies the process has sufficient privileges.
func checkPrivileges(logf func(string, ...any)) {
	switch runtime.GOOS {
	case "linux":
		if os.Getuid() != 0 {
			fmt.Fprintln(os.Stderr, "")
			fmt.Fprintln(os.Stderr, "ERROR: mct requires root privileges to create TUN devices.")
			fmt.Fprintln(os.Stderr, "")
			fmt.Fprintln(os.Stderr, "Options:")
			fmt.Fprintf(os.Stderr, "  1. Run with sudo:  sudo %s\n", os.Args[0])
			fmt.Fprintln(os.Stderr, "  2. Add capability:  sudo setcap cap_net_admin+eip "+os.Args[0])
			fmt.Fprintln(os.Stderr, "")
			os.Exit(1)
		}
	case "darwin":
		if os.Getuid() != 0 {
			fmt.Fprintln(os.Stderr, "")
			fmt.Fprintln(os.Stderr, "ERROR: mct requires root privileges to create TUN devices.")
			fmt.Fprintf(os.Stderr, "Run with:  sudo %s\n", os.Args[0])
			fmt.Fprintln(os.Stderr, "")
			os.Exit(1)
		}
	case "windows":
		// Windows: WinTun requires administrator. If not elevated,
		// it will fail with a clear error when creating the TUN.
		// A UAC prompt could be triggered here, but for now we let
		// WinTun's error message guide the user.
		logf("note: Windows requires Administrator privileges for TUN creation")
	}
}

// printManualUsage prints usage for manual mode.
func printManualUsage() {
	fmt.Fprintf(os.Stderr, "Usage (manual mode):\n\n")
	fmt.Fprintf(os.Stderr, "  Direct UDP:\n")
	fmt.Fprintf(os.Stderr, "    sudo mct --mode manual --peer-key <hex> --peer-endpoint <ip:port> --peer-ip <ip/mask>\n\n")
	fmt.Fprintf(os.Stderr, "  DERP relay:\n")
	fmt.Fprintf(os.Stderr, "    sudo mct --mode manual --peer-key <hex> --peer-ip <ip/mask> --derp-url http://derp:3340\n\n")
	fmt.Fprintf(os.Stderr, "  DERP + Disco:\n")
	fmt.Fprintf(os.Stderr, "    sudo mct --mode manual --peer-key <hex> --peer-disco-key <hex> --peer-ip <ip/mask> --derp-url http://derp:3340\n\n")
	fmt.Fprintf(os.Stderr, "  Show keys:\n")
	fmt.Fprintf(os.Stderr, "    mct --show-key\n\n")
}

// extractHost extracts the hostname from a URL like "http://host:port".
func extractHost(rawURL string) string {
	s := rawURL
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.Index(s, "/"); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.LastIndex(s, ":"); idx >= 0 {
		return s[:idx]
	}
	return s
}

// extractPort extracts the port from a URL. Returns 443 as default.
func extractPort(rawURL string) int {
	s := rawURL
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.Index(s, "/"); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.LastIndex(s, ":"); idx >= 0 {
		port := 0
		for _, c := range s[idx+1:] {
			if c >= '0' && c <= '9' {
				port = port*10 + int(c-'0')
			} else {
				break
			}
		}
		if port > 0 {
			return port
		}
	}
	if strings.HasPrefix(rawURL, "https") {
		return 443
	}
	return 80
}
