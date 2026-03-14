package key

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNewNode(t *testing.T) {
	priv, pub, err := NewNode()
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if priv.IsZero() {
		t.Fatal("private key is zero")
	}
	if pub.IsZero() {
		t.Fatal("public key is zero")
	}

	// Verify clamping.
	if priv[0]&7 != 0 {
		t.Fatalf("private key not clamped: first byte low bits = %d", priv[0]&7)
	}
	if priv[31]&128 != 0 {
		t.Fatalf("private key not clamped: high bit set")
	}
	if priv[31]&64 == 0 {
		t.Fatalf("private key not clamped: bit 254 not set")
	}

	// Derive public key again and verify consistency.
	pub2, err := priv.Public()
	if err != nil {
		t.Fatalf("Public: %v", err)
	}
	if pub != pub2 {
		t.Fatal("public key derivation inconsistent")
	}
}

func TestNewDisco(t *testing.T) {
	priv, pub, err := NewDisco()
	if err != nil {
		t.Fatalf("NewDisco: %v", err)
	}
	if DiscoPrivate(NodePrivate{}) == priv {
		t.Fatal("disco private key is zero")
	}
	if DiscoPublic(NodePublic{}) == pub {
		t.Fatal("disco public key is zero")
	}
}

func TestHexRoundtrip(t *testing.T) {
	priv, pub, err := NewNode()
	if err != nil {
		t.Fatal(err)
	}

	// NodePrivate roundtrip.
	h := priv.Hex()
	priv2, err := NodePrivateFromHex(h)
	if err != nil {
		t.Fatalf("NodePrivateFromHex: %v", err)
	}
	if priv != priv2 {
		t.Fatal("NodePrivate hex roundtrip failed")
	}

	// NodePublic roundtrip.
	h = pub.Hex()
	pub2, err := NodePublicFromHex(h)
	if err != nil {
		t.Fatalf("NodePublicFromHex: %v", err)
	}
	if pub != pub2 {
		t.Fatal("NodePublic hex roundtrip failed")
	}
}

func TestParseKeyErrors(t *testing.T) {
	// Bad hex.
	_, err := NodePrivateFromHex("not-hex")
	if err == nil {
		t.Fatal("expected error for bad hex")
	}

	// Wrong length.
	_, err = NodePrivateFromHex("aabb")
	if err == nil {
		t.Fatal("expected error for short key")
	}
}

func TestStoreLoadOrGenerate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "subdir", "keys.json")

	// First call: generate.
	s1, err := LoadOrGenerate(path)
	if err != nil {
		t.Fatalf("LoadOrGenerate (new): %v", err)
	}
	if s1.NodePrivate.IsZero() || s1.NodePublic.IsZero() {
		t.Fatal("generated zero keys")
	}

	// Second call: load existing.
	s2, err := LoadOrGenerate(path)
	if err != nil {
		t.Fatalf("LoadOrGenerate (existing): %v", err)
	}
	if s1.NodePrivate != s2.NodePrivate {
		t.Fatal("node private key changed after reload")
	}
	if s1.NodePublic != s2.NodePublic {
		t.Fatal("node public key changed after reload")
	}
	if s1.DiscoPrivate != s2.DiscoPrivate {
		t.Fatal("disco private key changed after reload")
	}
	if s1.DiscoPublic != s2.DiscoPublic {
		t.Fatal("disco public key changed after reload")
	}

	// Verify file permissions.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	perm := info.Mode().Perm()
	if perm != 0600 {
		t.Fatalf("key file permissions = %o, want 0600", perm)
	}
}
