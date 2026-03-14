// Package config handles MCT configuration file loading and defaults.
//
// The config file is stored at ~/.mct/config.toml and contains:
//   - Coordination server address
//   - Network ID to join
//   - Node name
//   - DERP preferences
//   - Reasonable defaults for everything
package config

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/BurntSushi/toml"
)

// Config is the MCT node configuration.
type Config struct {
	// CoordServer is the coordination server URL (e.g. "http://coord:8080").
	CoordServer string `toml:"coord_server"`

	// Token is the authentication token for the coordination server.
	Token string `toml:"token"`

	// NetworkID is the network to join. Empty = auto-assign to default.
	NetworkID string `toml:"network_id"`

	// NodeName is a human-readable name for this node.
	// Defaults to the hostname.
	NodeName string `toml:"node_name"`

	// ListenPort is the WireGuard UDP listen port. 0 = auto.
	ListenPort int `toml:"listen_port"`

	// TUNName is the TUN device name. Empty = auto.
	TUNName string `toml:"tun_name"`

	// DERPRegion is the preferred home DERP region. 0 = auto.
	DERPRegion int `toml:"derp_region"`

	// LogLevel controls logging verbosity: "debug", "info", "warn", "error".
	LogLevel string `toml:"log_level"`

	// Mode controls operation mode: "auto" (coord-based), "manual" (flags-based).
	Mode string `toml:"mode"`
}

// DefaultConfig returns a Config with reasonable defaults.
func DefaultConfig() Config {
	hostname, _ := os.Hostname()
	return Config{
		CoordServer: "http://localhost:8080",
		ListenPort:  0,
		DERPRegion:  1,
		NodeName:    hostname,
		LogLevel:    "info",
		Mode:        "auto",
	}
}

// DefaultPath returns the default config file path (~/.mct/config.toml).
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("user home dir: %w", err)
	}
	return filepath.Join(home, ".mct", "config.toml"), nil
}

// Load reads the config from a TOML file.
// If the file doesn't exist, it returns default config and false.
// If the file exists and is valid, it returns the config and true.
func Load(path string) (Config, bool, error) {
	cfg := DefaultConfig()

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, false, nil
		}
		return cfg, false, fmt.Errorf("read config: %w", err)
	}

	if err := toml.Unmarshal(data, &cfg); err != nil {
		return cfg, false, fmt.Errorf("parse config: %w", err)
	}

	// Apply defaults for empty fields.
	if cfg.NodeName == "" {
		hostname, _ := os.Hostname()
		cfg.NodeName = hostname
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	if cfg.Mode == "" {
		cfg.Mode = "auto"
	}

	return cfg, true, nil
}

// Save writes the config to a TOML file.
func Save(path string, cfg Config) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create config file: %w", err)
	}
	defer f.Close()

	// Write a commented header.
	header := `# MCT Configuration
# This file is auto-generated on first run. Edit as needed.
#
# coord_server: URL of the coordination server
# token: authentication token (leave empty if server has no auth)
# network_id: network to join (leave empty for auto-assignment)
# node_name: human-readable name for this node
# listen_port: WireGuard UDP port (0 = auto-select)
# tun_name: TUN device name (empty = auto)
# derp_region: preferred DERP relay region (1 = default)
# log_level: "debug", "info", "warn", "error"
# mode: "auto" (use coordination server) or "manual" (use CLI flags)

`
	if _, err := f.WriteString(header); err != nil {
		return fmt.Errorf("write config header: %w", err)
	}

	enc := toml.NewEncoder(f)
	if err := enc.Encode(cfg); err != nil {
		return fmt.Errorf("encode config: %w", err)
	}

	return nil
}

// LoadOrCreate loads the config from path, or creates a default one if it doesn't exist.
func LoadOrCreate(path string) (Config, error) {
	cfg, found, err := Load(path)
	if err != nil {
		return cfg, err
	}
	if !found {
		// Save default config.
		if err := Save(path, cfg); err != nil {
			return cfg, fmt.Errorf("save default config: %w", err)
		}
	}
	return cfg, nil
}
