package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.CoordServer == "" {
		t.Error("expected non-empty default CoordServer")
	}
	if cfg.Mode != "auto" {
		t.Errorf("default mode = %q, want 'auto'", cfg.Mode)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("default log level = %q, want 'info'", cfg.LogLevel)
	}
	if cfg.NodeName == "" {
		t.Error("expected non-empty default NodeName (hostname)")
	}
}

func TestSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")

	cfg := Config{
		CoordServer: "http://test:9090",
		Token:       "mytoken",
		NetworkID:   "net123",
		NodeName:    "testnode",
		ListenPort:  51820,
		DERPRegion:  2,
		LogLevel:    "debug",
		Mode:        "manual",
	}

	// Save.
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}

	// Verify file exists.
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}

	// Load.
	loaded, found, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Error("expected found=true")
	}

	if loaded.CoordServer != cfg.CoordServer {
		t.Errorf("CoordServer = %q, want %q", loaded.CoordServer, cfg.CoordServer)
	}
	if loaded.Token != cfg.Token {
		t.Errorf("Token = %q, want %q", loaded.Token, cfg.Token)
	}
	if loaded.NetworkID != cfg.NetworkID {
		t.Errorf("NetworkID = %q, want %q", loaded.NetworkID, cfg.NetworkID)
	}
	if loaded.NodeName != cfg.NodeName {
		t.Errorf("NodeName = %q, want %q", loaded.NodeName, cfg.NodeName)
	}
	if loaded.ListenPort != cfg.ListenPort {
		t.Errorf("ListenPort = %d, want %d", loaded.ListenPort, cfg.ListenPort)
	}
	if loaded.DERPRegion != cfg.DERPRegion {
		t.Errorf("DERPRegion = %d, want %d", loaded.DERPRegion, cfg.DERPRegion)
	}
	if loaded.Mode != cfg.Mode {
		t.Errorf("Mode = %q, want %q", loaded.Mode, cfg.Mode)
	}
}

func TestLoadMissing(t *testing.T) {
	cfg, found, err := Load("/nonexistent/path/config.toml")
	if err != nil {
		t.Fatal(err)
	}
	if found {
		t.Error("expected found=false for missing file")
	}
	// Should return defaults.
	if cfg.Mode != "auto" {
		t.Errorf("default mode = %q, want 'auto'", cfg.Mode)
	}
}

func TestLoadOrCreate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "subdir", "config.toml")

	// File doesn't exist — should create it with defaults.
	cfg, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != "auto" {
		t.Errorf("mode = %q, want 'auto'", cfg.Mode)
	}

	// File should now exist.
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}

	// Load again — should find the file.
	cfg2, found, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Error("expected found=true after LoadOrCreate")
	}
	if cfg2.CoordServer != cfg.CoordServer {
		t.Errorf("CoordServer mismatch after reload")
	}
}
