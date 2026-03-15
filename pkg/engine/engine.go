// Package engine wires together the TUN device, wireguard-go, and magicsock
// into a working WireGuard tunnel engine.
package engine

import (
	"fmt"
	"net/netip"
	"strings"

	"golang.zx2c4.com/wireguard/device"

	"github.com/mct-joken/mct/pkg/derp"
	"github.com/mct-joken/mct/pkg/key"
	"github.com/mct-joken/mct/pkg/magicsock"
	"github.com/mct-joken/mct/pkg/tundev"
)

// Engine manages the WireGuard tunnel lifecycle.
type Engine struct {
	tunDev    *tundev.TUNDevice
	wgDevice  *device.Device
	magicConn *magicsock.Conn
	keys      *key.State
	logf      func(format string, args ...any)
}

// Config holds all configuration for the engine.
type Config struct {
	// TUN device settings.
	TUNName string
	MTU     int

	// This node's virtual IP in the mesh network.
	LocalIP netip.Prefix

	// Keys for this node.
	Keys *key.State

	// ListenPort is the UDP port for WireGuard. 0 = auto.
	ListenPort uint16

	// Peers to connect to (Phase 1: manual config).
	Peers []PeerConfig

	// DERPMap is the set of DERP relay servers. Nil = no DERP.
	DERPMap *derp.DERPMap

	// HomeRegion is this node's preferred DERP region. 0 = none.
	HomeRegion int

	// Logf is the logging function.
	Logf func(format string, args ...any)
}

// PeerConfig defines a single WireGuard peer.
type PeerConfig struct {
	// PublicKey is the peer's WireGuard public key.
	PublicKey key.NodePublic

	// Endpoint is the peer's network address (e.g. "1.2.3.4:51820").
	// Empty if the peer is DERP-only.
	Endpoint string

	// AllowedIPs are the IP ranges routed through this peer.
	AllowedIPs []netip.Prefix

	// PersistentKeepalive in seconds. 0 = disabled.
	PersistentKeepalive int

	// DERPRegion is the peer's home DERP region.
	// Used when Endpoint is empty (DERP-only peer).
	DERPRegion int

	// DiscoKey is the peer's Disco public key.
	// Required for Disco NAT traversal. If zero, Disco is disabled for this peer.
	DiscoKey key.DiscoPublic
}

// New creates and starts a new Engine.
func New(cfg Config) (*Engine, error) {
	if cfg.Keys == nil {
		return nil, fmt.Errorf("engine: keys required")
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	// 1. Create TUN device.
	logf("engine: creating TUN device...")
	td, err := tundev.Create(tundev.Config{
		Name:    cfg.TUNName,
		MTU:     cfg.MTU,
		LocalIP: cfg.LocalIP,
	})
	if err != nil {
		td.Close()
		return nil, fmt.Errorf("engine: create tun: %w", err)
	}
	logf("engine: TUN device %s created, IP %s", td.Name, cfg.LocalIP)

	// 2. Create magicsock (our conn.Bind implementation).
	logf("engine: creating magicsock...")
	mc := magicsock.NewConn(magicsock.Options{
		Port:         cfg.ListenPort,
		PrivateKey:   cfg.Keys.NodePrivate,
		DiscoPrivate: cfg.Keys.DiscoPrivate,
		DiscoPublic:  cfg.Keys.DiscoPublic,
		DERPMap:      cfg.DERPMap,
		HomeRegion:   cfg.HomeRegion,
		Logf:         logf,
	})

	// Open UDP listening before wireguard-go tries to bind.
	if _, _, err := mc.Open(cfg.ListenPort); err != nil {
		mc.Close()
		td.Close()
		return nil, fmt.Errorf("engine: magicsock open: %w", err)
	}

	// 3. Register peers in the peer map so magicsock knows
	//    to route via DERP and/or use Disco.
	for _, p := range cfg.Peers {
		if p.Endpoint == "" && p.DERPRegion > 0 {
			if !p.DiscoKey.IsZero() {
				mc.SetPeerDERPAndDisco(p.PublicKey, p.DERPRegion, p.DiscoKey)
			} else {
				mc.SetPeerDERPRegion(p.PublicKey, p.DERPRegion)
			}
		} else if !p.DiscoKey.IsZero() {
			// Peer has a direct endpoint but also a disco key.
			mc.SetPeerDiscoKey(p.PublicKey, p.DiscoKey)
		}
	}

	// 4. Create wireguard-go device.
	logf("engine: creating wireguard-go device...")
	wgLogger := device.NewLogger(device.LogLevelVerbose, "wireguard: ")
	wgDev := device.NewDevice(td.Device, mc, wgLogger)

	// 5. Configure WireGuard via IPC (UAPI).
	uapi := buildUAPIConfig(cfg)
	logf("engine: configuring wireguard peers...")
	if err := wgDev.IpcSet(uapi); err != nil {
		wgDev.Close()
		mc.Close()
		td.Close()
		return nil, fmt.Errorf("engine: ipc set: %w", err)
	}

	// 6. Bring the device up.
	if err := wgDev.Up(); err != nil {
		wgDev.Close()
		mc.Close()
		td.Close()
		return nil, fmt.Errorf("engine: device up: %w", err)
	}

	logf("engine: running (DERP regions: %d)", countDERPRegions(cfg.DERPMap))

	return &Engine{
		tunDev:    td,
		wgDevice:  wgDev,
		magicConn: mc,
		keys:      cfg.Keys,
		logf:      logf,
	}, nil
}

// Reconfig reconfigures the engine with a new network map.
// It dynamically adds/removes WireGuard peers and updates the DERP map.
// This is the core of Phase 4 — called when the coordination client
// receives an updated NetworkMap.
func (e *Engine) Reconfig(peers []PeerConfig, derpMap *derp.DERPMap) error {
	e.logf("engine: reconfiguring with %d peers", len(peers))

	// 1. Update DERP map if provided.
	if derpMap != nil {
		e.UpdateDERPMap(derpMap)
	}

	// 2. Register all peers in magicsock's peer map.
	for _, p := range peers {
		if p.Endpoint == "" && p.DERPRegion > 0 {
			if !p.DiscoKey.IsZero() {
				e.magicConn.SetPeerDERPAndDisco(p.PublicKey, p.DERPRegion, p.DiscoKey)
			} else {
				e.magicConn.SetPeerDERPRegion(p.PublicKey, p.DERPRegion)
			}
		} else if !p.DiscoKey.IsZero() {
			e.magicConn.SetPeerDiscoKey(p.PublicKey, p.DiscoKey)
		}
	}

	// 3. Build new WireGuard UAPI config and apply it.
	// We use replace_peers=true to atomically replace all peers.
	uapi := buildReconfigUAPI(e.keys, peers)
	if err := e.wgDevice.IpcSet(uapi); err != nil {
		return fmt.Errorf("engine: reconfig ipc set: %w", err)
	}

	e.logf("engine: reconfigured successfully (%d peers, %d DERP regions)",
		len(peers), countDERPRegions(derpMap))
	return nil
}

// Close shuts down the engine: stops WireGuard, closes sockets, removes TUN.
func (e *Engine) Close() error {
	e.logf("engine: shutting down...")
	e.wgDevice.Close()
	e.magicConn.Close()
	e.tunDev.Close()
	e.logf("engine: stopped")
	return nil
}

// Wait blocks until the WireGuard device is closed.
func (e *Engine) Wait() {
	<-e.wgDevice.Wait()
}

// TUNName returns the name of the TUN interface.
func (e *Engine) TUNName() string {
	return e.tunDev.Name
}

// WireGuardDevice returns the underlying wireguard-go device
// (for diagnostics or advanced usage).
func (e *Engine) WireGuardDevice() *device.Device {
	return e.wgDevice
}

// MagicConn returns the underlying magicsock connection.
func (e *Engine) MagicConn() *magicsock.Conn {
	return e.magicConn
}

// UpdateDERPMap updates the DERP map at runtime.
func (e *Engine) UpdateDERPMap(dm *derp.DERPMap) {
	e.magicConn.SetDERPMap(dm)
	e.logf("engine: updated DERP map (%d regions)", countDERPRegions(dm))
}

// buildUAPIConfig generates the UAPI configuration string for wireguard-go.
// Format documented at: https://www.wireguard.com/xplatform/
func buildUAPIConfig(cfg Config) string {
	var b strings.Builder

	// Set private key.
	fmt.Fprintf(&b, "private_key=%s\n", cfg.Keys.NodePrivate.Hex())

	// Always write listen_port (even 0) so wireguard-go triggers a bind.
	// Without this, IpcSet never calls Bind.Open() and the port stays unbound.
	fmt.Fprintf(&b, "listen_port=%d\n", cfg.ListenPort)

	// Configure peers.
	for _, p := range cfg.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", p.PublicKey.Hex())
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		for _, aip := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", aip.String())
		}
		if p.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.PersistentKeepalive)
		}
	}

	return b.String()
}

// countDERPRegions returns the number of regions in a DERP map.
func countDERPRegions(dm *derp.DERPMap) int {
	if dm == nil {
		return 0
	}
	return len(dm.Regions)
}

// buildReconfigUAPI generates a UAPI config string for reconfiguration.
// It includes replace_peers=true to atomically replace the entire peer set.
func buildReconfigUAPI(keys *key.State, peers []PeerConfig) string {
	var b strings.Builder

	// Set private key (required even on reconfig).
	fmt.Fprintf(&b, "private_key=%s\n", keys.NodePrivate.Hex())

	// Replace all existing peers.
	fmt.Fprintf(&b, "replace_peers=true\n")

	// Configure new peer set.
	for _, p := range peers {
		fmt.Fprintf(&b, "public_key=%s\n", p.PublicKey.Hex())
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		// Replace allowed IPs for this peer.
		fmt.Fprintf(&b, "replace_allowed_ips=true\n")
		for _, aip := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", aip.String())
		}
		if p.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.PersistentKeepalive)
		}
	}

	return b.String()
}
