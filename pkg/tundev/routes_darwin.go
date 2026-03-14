//go:build darwin

package tundev

import (
	"fmt"
	"net/netip"
	"os/exec"
)

func defaultTUNName() string {
	return "utun" // macOS auto-assigns utunN
}

func (t *TUNDevice) configureAddress() error {
	ip := t.LocalIP.Addr().String()
	mask := t.LocalIP.Masked().String()

	// ifconfig utunN inet 10.100.0.1 10.100.0.1 netmask 255.255.255.0
	cmd := exec.Command("ifconfig", t.Name, "inet", ip, ip, "netmask", prefixToNetmask(t.LocalIP))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ifconfig %s: %s: %w", t.Name, string(out), err)
	}

	// route add -net <subnet> -interface <utunN>
	cmd = exec.Command("route", "add", "-net", mask, "-interface", t.Name)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("route add %s: %s: %w", mask, string(out), err)
	}

	return nil
}

func prefixToNetmask(p netip.Prefix) string {
	// Only handle IPv4 for now.
	bits := p.Bits()
	mask := uint32(0xFFFFFFFF) << (32 - bits)
	return fmt.Sprintf("%d.%d.%d.%d",
		(mask>>24)&0xFF, (mask>>16)&0xFF, (mask>>8)&0xFF, mask&0xFF)
}
