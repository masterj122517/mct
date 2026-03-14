//go:build windows

package tundev

import (
	"fmt"
	"os/exec"
)

func defaultTUNName() string {
	return "MCT"
}

func (t *TUNDevice) configureAddress() error {
	ip := t.LocalIP.Addr().String()
	mask := prefixToNetmaskWin(t.LocalIP.Bits())

	// netsh interface ip set address "MCT" static 10.100.0.1 255.255.255.0
	cmd := exec.Command("netsh", "interface", "ip", "set", "address",
		t.Name, "static", ip, mask)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh set address: %s: %w", string(out), err)
	}

	return nil
}

func prefixToNetmaskWin(bits int) string {
	mask := uint32(0xFFFFFFFF) << (32 - bits)
	return fmt.Sprintf("%d.%d.%d.%d",
		(mask>>24)&0xFF, (mask>>16)&0xFF, (mask>>8)&0xFF, mask&0xFF)
}
