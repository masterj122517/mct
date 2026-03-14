// Package key provides key generation, serialization, and persistent storage
// for WireGuard (Curve25519) and Disco keypairs used by MCT nodes.
package key

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

const KeySize = 32

// NodePrivate is a WireGuard Curve25519 private key.
type NodePrivate [KeySize]byte

// NodePublic is a WireGuard Curve25519 public key.
type NodePublic [KeySize]byte

// DiscoPrivate is a Disco NaCl box Curve25519 private key.
type DiscoPrivate [KeySize]byte

// DiscoPublic is a Disco NaCl box Curve25519 public key.
type DiscoPublic [KeySize]byte

// NewNode generates a fresh WireGuard keypair.
func NewNode() (NodePrivate, NodePublic, error) {
	var priv NodePrivate
	if _, err := rand.Read(priv[:]); err != nil {
		return NodePrivate{}, NodePublic{}, fmt.Errorf("generate node key: %w", err)
	}
	// Clamp the private key per Curve25519 convention.
	clampKey(&priv)

	pub, err := computePublic(priv[:])
	if err != nil {
		return NodePrivate{}, NodePublic{}, fmt.Errorf("compute node public key: %w", err)
	}
	return priv, pub, nil
}

// NewDisco generates a fresh Disco keypair (also Curve25519, used for NaCl box).
func NewDisco() (DiscoPrivate, DiscoPublic, error) {
	var priv DiscoPrivate
	if _, err := rand.Read(priv[:]); err != nil {
		return DiscoPrivate{}, DiscoPublic{}, fmt.Errorf("generate disco key: %w", err)
	}
	clampKey((*NodePrivate)(&priv))

	pub, err := computePublic(priv[:])
	if err != nil {
		return DiscoPrivate{}, DiscoPublic{}, fmt.Errorf("compute disco public key: %w", err)
	}
	return priv, DiscoPublic(pub), nil
}

// Public derives the NodePublic key from a NodePrivate key.
func (k NodePrivate) Public() (NodePublic, error) {
	return computePublic(k[:])
}

// IsZero reports whether the key is all zeroes.
func (k NodePrivate) IsZero() bool {
	return k == NodePrivate{}
}

// IsZero reports whether the key is all zeroes.
func (k NodePublic) IsZero() bool {
	return k == NodePublic{}
}

// IsZero reports whether the key is all zeroes.
func (k DiscoPrivate) IsZero() bool {
	return k == DiscoPrivate{}
}

// IsZero reports whether the key is all zeroes.
func (k DiscoPublic) IsZero() bool {
	return k == DiscoPublic{}
}

// Hex returns the hex-encoded string of the key.
func (k NodePrivate) Hex() string { return hex.EncodeToString(k[:]) }

// Hex returns the hex-encoded string of the key.
func (k NodePublic) Hex() string { return hex.EncodeToString(k[:]) }

// Hex returns the hex-encoded string of the key.
func (k DiscoPrivate) Hex() string { return hex.EncodeToString(k[:]) }

// Hex returns the hex-encoded string of the key.
func (k DiscoPublic) Hex() string { return hex.EncodeToString(k[:]) }

// NodePrivateFromHex parses a hex-encoded private key.
func NodePrivateFromHex(s string) (NodePrivate, error) {
	return parseKey[NodePrivate](s)
}

// NodePublicFromHex parses a hex-encoded public key.
func NodePublicFromHex(s string) (NodePublic, error) {
	return parseKey[NodePublic](s)
}

// DiscoPrivateFromHex parses a hex-encoded private key.
func DiscoPrivateFromHex(s string) (DiscoPrivate, error) {
	return parseKey[DiscoPrivate](s)
}

// DiscoPublicFromHex parses a hex-encoded public key.
func DiscoPublicFromHex(s string) (DiscoPublic, error) {
	return parseKey[DiscoPublic](s)
}

// --- internal helpers ---

func clampKey(k *NodePrivate) {
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
}

func computePublic(priv []byte) (NodePublic, error) {
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return NodePublic{}, err
	}
	var out NodePublic
	copy(out[:], pub)
	return out, nil
}

type keyLike interface {
	~[KeySize]byte
}

func parseKey[K keyLike](s string) (K, error) {
	var k K
	b, err := hex.DecodeString(s)
	if err != nil {
		return k, fmt.Errorf("decode key hex: %w", err)
	}
	if len(b) != KeySize {
		return k, fmt.Errorf("key length %d, want %d", len(b), KeySize)
	}
	copy(k[:], b)
	return k, nil
}
