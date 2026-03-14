// Package tundev provides cross-platform TUN device creation and route management.
package tundev

import (
	"fmt"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
)

const DefaultMTU = 1420

// Config holds TUN device configuration.
type Config struct {
	// Name is the desired TUN interface name.
	// On macOS this must be "utun" (kernel auto-assigns utunN).
	// On Linux this can be a custom name like "mct0".
	// On Windows this can be a descriptive name.
	Name string

	// MTU for the tunnel interface. Defaults to 1420 if zero.
	MTU int

	// LocalIP is the virtual IP address to assign to this interface.
	LocalIP netip.Prefix
}

// TUNDevice wraps a wireguard-go tun.Device with route management.
type TUNDevice struct {
	Device   tun.Device
	Name     string
	LocalIP  netip.Prefix
	isClosed bool
}

// Create creates a new TUN device, assigns the IP, and configures routes.
func Create(cfg Config) (*TUNDevice, error) {
	if cfg.MTU == 0 {
		cfg.MTU = DefaultMTU
	}
	if cfg.Name == "" {
		cfg.Name = defaultTUNName()
	}

	dev, err := tun.CreateTUN(cfg.Name, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("create tun device: %w", err)
	}

	// Read the actual interface name assigned by the kernel.
	actualName, err := dev.Name()
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("get tun name: %w", err)
	}

	td := &TUNDevice{
		Device:  dev,
		Name:    actualName,
		LocalIP: cfg.LocalIP,
	}

	// Configure IP address and routes.
	if cfg.LocalIP.IsValid() {
		if err := td.configureAddress(); err != nil {
			dev.Close()
			return nil, fmt.Errorf("configure address: %w", err)
		}
	}

	return td, nil
}

// Close shuts down the TUN device and cleans up routes.
func (t *TUNDevice) Close() error {
	if t.isClosed {
		return nil
	}
	t.isClosed = true
	return t.Device.Close()
}
