// Package key provides persistent storage for MCT node keys.
package key

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// State holds all keypairs for a node.
type State struct {
	NodePrivate  NodePrivate  `json:"node_private"`
	NodePublic   NodePublic   `json:"node_public"`
	DiscoPrivate DiscoPrivate `json:"disco_private"`
	DiscoPublic  DiscoPublic  `json:"disco_public"`
}

// stateJSON is the JSON-friendly representation for serialization.
type stateJSON struct {
	NodePrivate  string `json:"node_private"`
	NodePublic   string `json:"node_public"`
	DiscoPrivate string `json:"disco_private"`
	DiscoPublic  string `json:"disco_public"`
}

// DefaultDir returns the default MCT config directory (~/.mct).
func DefaultDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("user home dir: %w", err)
	}
	return filepath.Join(home, ".mct"), nil
}

// DefaultPath returns the default key file path (~/.mct/keys.json).
func DefaultPath() (string, error) {
	dir, err := DefaultDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "keys.json"), nil
}

// LoadOrGenerate loads keys from path. If the file does not exist,
// it generates new keys, saves them, and returns the new state.
func LoadOrGenerate(path string) (*State, error) {
	s, err := Load(path)
	if err == nil {
		return s, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("load keys: %w", err)
	}

	// Generate new keys.
	s, err = Generate()
	if err != nil {
		return nil, err
	}

	// Ensure directory exists.
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create key dir: %w", err)
	}

	if err := Save(path, s); err != nil {
		return nil, err
	}
	return s, nil
}

// Generate creates a fresh State with new keypairs.
func Generate() (*State, error) {
	nodePriv, nodePub, err := NewNode()
	if err != nil {
		return nil, err
	}
	discoPriv, discoPub, err := NewDisco()
	if err != nil {
		return nil, err
	}
	return &State{
		NodePrivate:  nodePriv,
		NodePublic:   nodePub,
		DiscoPrivate: discoPriv,
		DiscoPublic:  discoPub,
	}, nil
}

// Load reads a State from a JSON file.
func Load(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var j stateJSON
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, fmt.Errorf("parse keys: %w", err)
	}
	nodePriv, err := NodePrivateFromHex(j.NodePrivate)
	if err != nil {
		return nil, fmt.Errorf("node private: %w", err)
	}
	nodePub, err := NodePublicFromHex(j.NodePublic)
	if err != nil {
		return nil, fmt.Errorf("node public: %w", err)
	}
	discoPriv, err := DiscoPrivateFromHex(j.DiscoPrivate)
	if err != nil {
		return nil, fmt.Errorf("disco private: %w", err)
	}
	discoPub, err := DiscoPublicFromHex(j.DiscoPublic)
	if err != nil {
		return nil, fmt.Errorf("disco public: %w", err)
	}
	return &State{
		NodePrivate:  nodePriv,
		NodePublic:   nodePub,
		DiscoPrivate: discoPriv,
		DiscoPublic:  discoPub,
	}, nil
}

// Save writes a State to a JSON file with mode 0600.
func Save(path string, s *State) error {
	j := stateJSON{
		NodePrivate:  s.NodePrivate.Hex(),
		NodePublic:   s.NodePublic.Hex(),
		DiscoPrivate: s.DiscoPrivate.Hex(),
		DiscoPublic:  s.DiscoPublic.Hex(),
	}
	data, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal keys: %w", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("write keys: %w", err)
	}
	return nil
}
