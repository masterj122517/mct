// Package disco implements the Disco NAT traversal protocol used
// by magicsock to establish direct UDP paths between peers.
//
// Disco messages are distinct from WireGuard packets and use their own
// NaCl box encryption with Disco keypairs (not WireGuard keys).
//
// Wire format:
//
//	[6B magic "TS💬"] [32B sender disco pubkey] [24B nonce] [nacl box payload]
//
// Decrypted payload:
//
//	[1B MessageType] [1B Version] [message data]
//
// Three message types:
//   - Ping  (0x01): probe a path, contains TxID[12]byte
//   - Pong  (0x02): reply to Ping, contains TxID + Src AddrPort
//   - CallMeMaybe (0x03): sent via DERP only, contains candidate address list
package disco

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/crypto/nacl/box"

	"github.com/mct-joken/mct/pkg/key"
)

// Magic is the 6-byte prefix that distinguishes Disco messages from WireGuard packets.
// "TS💬" = 0x54 0x53 0xf0 0x9f 0x92 0xac
var Magic = [6]byte{0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac}

// Message types.
const (
	TypePing        byte = 0x01
	TypePong        byte = 0x02
	TypeCallMeMaybe byte = 0x03
)

// Current protocol version.
const Version byte = 0x00

// TxID is a random transaction ID used to correlate Ping and Pong messages.
type TxID [12]byte

// NewTxID generates a random transaction ID.
func NewTxID() TxID {
	var id TxID
	rand.Read(id[:])
	return id
}

// HeaderSize is the size of the Disco wire header before the NaCl box:
// 6 (magic) + 32 (sender pubkey) + 24 (nonce) = 62 bytes.
const HeaderSize = 6 + key.KeySize + 24

// NonceSize is the NaCl box nonce size.
const NonceSize = 24

// Overhead is the NaCl box overhead (poly1305 MAC).
const Overhead = box.Overhead // 16

// --- Messages ---

// Ping is a Disco Ping message. It probes a path to a peer.
type Ping struct {
	TxID TxID
}

// Pong is a Disco Pong message. It replies to a Ping with the observed source address.
type Pong struct {
	TxID TxID
	Src  netip.AddrPort // The source address of the Ping as seen by the responder.
}

// CallMeMaybe is a Disco CallMeMaybe message. It is sent only via DERP
// and tells the peer to try connecting to the sender's candidate addresses.
type CallMeMaybe struct {
	MyAddrs []netip.AddrPort // Candidate addresses to try.
}

// Message is the union type for all Disco messages.
type Message interface {
	discoMessage()
}

func (Ping) discoMessage()        {}
func (Pong) discoMessage()        {}
func (CallMeMaybe) discoMessage() {}

// --- Encoding ---

// MarshalPayload serializes a Disco message into the plaintext payload
// (before NaCl box encryption): [1B type][1B version][message data].
func MarshalPayload(msg Message) ([]byte, error) {
	switch m := msg.(type) {
	case Ping:
		buf := make([]byte, 2+len(m.TxID))
		buf[0] = TypePing
		buf[1] = Version
		copy(buf[2:], m.TxID[:])
		return buf, nil

	case Pong:
		// TxID (12) + AddrPort (variable, marshaled as binary).
		apBytes, err := m.Src.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("disco: marshal pong src: %w", err)
		}
		buf := make([]byte, 2+len(m.TxID)+2+len(apBytes))
		buf[0] = TypePong
		buf[1] = Version
		copy(buf[2:14], m.TxID[:])
		binary.LittleEndian.PutUint16(buf[14:16], uint16(len(apBytes)))
		copy(buf[16:], apBytes)
		return buf, nil

	case CallMeMaybe:
		// Count of addresses (2B) + each address marshaled with length prefix.
		buf := make([]byte, 2+2) // type + version + count
		buf[0] = TypeCallMeMaybe
		buf[1] = Version
		binary.LittleEndian.PutUint16(buf[2:4], uint16(len(m.MyAddrs)))
		for _, ap := range m.MyAddrs {
			apBytes, err := ap.MarshalBinary()
			if err != nil {
				return nil, fmt.Errorf("disco: marshal callmemaybe addr: %w", err)
			}
			lb := make([]byte, 2)
			binary.LittleEndian.PutUint16(lb, uint16(len(apBytes)))
			buf = append(buf, lb...)
			buf = append(buf, apBytes...)
		}
		return buf, nil

	default:
		return nil, fmt.Errorf("disco: unknown message type %T", msg)
	}
}

// UnmarshalPayload deserializes a Disco plaintext payload into a Message.
func UnmarshalPayload(data []byte) (Message, error) {
	if len(data) < 2 {
		return nil, errors.New("disco: payload too short")
	}
	msgType := data[0]
	// version := data[1] // Currently unused, reserved for future.
	body := data[2:]

	switch msgType {
	case TypePing:
		if len(body) < 12 {
			return nil, errors.New("disco: ping payload too short")
		}
		var p Ping
		copy(p.TxID[:], body[:12])
		return p, nil

	case TypePong:
		if len(body) < 14 { // TxID(12) + len(2)
			return nil, errors.New("disco: pong payload too short")
		}
		var p Pong
		copy(p.TxID[:], body[:12])
		apLen := binary.LittleEndian.Uint16(body[12:14])
		if len(body) < 14+int(apLen) {
			return nil, errors.New("disco: pong addr truncated")
		}
		if err := p.Src.UnmarshalBinary(body[14 : 14+apLen]); err != nil {
			return nil, fmt.Errorf("disco: pong unmarshal addr: %w", err)
		}
		return p, nil

	case TypeCallMeMaybe:
		if len(body) < 2 {
			return nil, errors.New("disco: callmemaybe payload too short")
		}
		count := binary.LittleEndian.Uint16(body[0:2])
		rest := body[2:]
		cmm := CallMeMaybe{
			MyAddrs: make([]netip.AddrPort, 0, count),
		}
		for i := 0; i < int(count); i++ {
			if len(rest) < 2 {
				return nil, errors.New("disco: callmemaybe addr list truncated")
			}
			apLen := binary.LittleEndian.Uint16(rest[0:2])
			rest = rest[2:]
			if len(rest) < int(apLen) {
				return nil, errors.New("disco: callmemaybe addr data truncated")
			}
			var ap netip.AddrPort
			if err := ap.UnmarshalBinary(rest[:apLen]); err != nil {
				return nil, fmt.Errorf("disco: callmemaybe unmarshal addr: %w", err)
			}
			cmm.MyAddrs = append(cmm.MyAddrs, ap)
			rest = rest[apLen:]
		}
		return cmm, nil

	default:
		return nil, fmt.Errorf("disco: unknown message type 0x%02x", msgType)
	}
}

// --- NaCl Box Encryption/Decryption ---

// Seal encrypts a Disco message and wraps it in the full wire format:
//
//	[6B magic][32B sender disco pubkey][24B nonce][nacl box encrypted payload]
//
// The encryption uses the sender's Disco private key and the recipient's
// Disco public key to compute a shared secret via NaCl box (X25519 + XSalsa20 + Poly1305).
func Seal(msg Message, senderPriv key.DiscoPrivate, senderPub key.DiscoPublic, recipientPub key.DiscoPublic) ([]byte, error) {
	payload, err := MarshalPayload(msg)
	if err != nil {
		return nil, err
	}

	var nonce [NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("disco: generate nonce: %w", err)
	}

	privKey := (*[32]byte)(&senderPriv)
	peerKey := (*[32]byte)(&recipientPub)

	sealed := box.Seal(nil, payload, &nonce, peerKey, privKey)

	// Build full wire message.
	wire := make([]byte, HeaderSize+len(sealed))
	copy(wire[0:6], Magic[:])
	copy(wire[6:38], senderPub[:])
	copy(wire[38:62], nonce[:])
	copy(wire[62:], sealed)

	return wire, nil
}

// Open parses the wire header, looks up the sender's Disco public key,
// decrypts the NaCl box, and returns the parsed Message along with the
// sender's Disco public key.
//
// The recipientPriv is this node's Disco private key.
func Open(wire []byte, recipientPriv key.DiscoPrivate) (Message, key.DiscoPublic, error) {
	senderPub, nonce, ciphertext, err := ParseHeader(wire)
	if err != nil {
		return nil, key.DiscoPublic{}, err
	}

	privKey := (*[32]byte)(&recipientPriv)
	peerKey := (*[32]byte)(&senderPub)

	plaintext, ok := box.Open(nil, ciphertext, &nonce, peerKey, privKey)
	if !ok {
		return nil, senderPub, errors.New("disco: decryption failed (bad key or corrupted)")
	}

	msg, err := UnmarshalPayload(plaintext)
	if err != nil {
		return nil, senderPub, err
	}

	return msg, senderPub, nil
}

// ParseHeader extracts the sender's Disco public key, nonce, and ciphertext
// from a Disco wire message without decrypting.
func ParseHeader(wire []byte) (senderPub key.DiscoPublic, nonce [NonceSize]byte, ciphertext []byte, err error) {
	if len(wire) < HeaderSize+Overhead {
		return key.DiscoPublic{}, [NonceSize]byte{}, nil, errors.New("disco: message too short")
	}

	var magic [6]byte
	copy(magic[:], wire[0:6])
	if magic != Magic {
		return key.DiscoPublic{}, [NonceSize]byte{}, nil, errors.New("disco: bad magic")
	}

	copy(senderPub[:], wire[6:38])
	copy(nonce[:], wire[38:62])
	ciphertext = wire[62:]

	return senderPub, nonce, ciphertext, nil
}

// IsDisco reports whether the given data starts with the Disco magic prefix.
// This is used to distinguish Disco messages from WireGuard packets on the
// same UDP socket.
func IsDisco(data []byte) bool {
	if len(data) < 6 {
		return false
	}
	return data[0] == Magic[0] &&
		data[1] == Magic[1] &&
		data[2] == Magic[2] &&
		data[3] == Magic[3] &&
		data[4] == Magic[4] &&
		data[5] == Magic[5]
}
