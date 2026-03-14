//go:build linux

package tundev

import (
	"fmt"
	"os/exec"
)

func defaultTUNName() string {
	return "mct0"
}

func (t *TUNDevice) configureAddress() error {
	ip := t.LocalIP.String() // e.g. "10.100.0.1/24"

	// ip addr add 10.100.0.1/24 dev mct0
	cmd := exec.Command("ip", "addr", "add", ip, "dev", t.Name)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ip addr add: %s: %w", string(out), err)
	}

	// ip link set mct0 up
	cmd = exec.Command("ip", "link", "set", t.Name, "up")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ip link set up: %s: %w", string(out), err)
	}

	return nil
}
