package disco

import (
	"net/netip"
	"testing"

	"github.com/mct-joken/mct/pkg/key"
)

// TestIsDisco checks magic prefix detection.
func TestIsDisco(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"valid magic", Magic[:], true},
		{"valid magic + data", append(Magic[:], make([]byte, 100)...), true},
		{"too short", []byte{0x54, 0x53}, false},
		{"wrong magic", []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, false},
		{"wireguard packet (0x04)", append([]byte{0x04}, make([]byte, 5)...), false},
		{"empty", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsDisco(tt.data); got != tt.want {
				t.Errorf("IsDisco = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestPingRoundtrip tests marshal/unmarshal of a Ping message.
func TestPingRoundtrip(t *testing.T) {
	txID := NewTxID()
	orig := Ping{TxID: txID}

	data, err := MarshalPayload(orig)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if data[0] != TypePing {
		t.Fatalf("type byte = 0x%02x, want 0x%02x", data[0], TypePing)
	}

	msg, err := UnmarshalPayload(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	got, ok := msg.(Ping)
	if !ok {
		t.Fatalf("expected Ping, got %T", msg)
	}
	if got.TxID != txID {
		t.Errorf("TxID mismatch")
	}
}

// TestPongRoundtrip tests marshal/unmarshal of a Pong message.
func TestPongRoundtrip(t *testing.T) {
	txID := NewTxID()
	orig := Pong{
		TxID: txID,
		Src:  netip.MustParseAddrPort("203.0.113.42:12345"),
	}

	data, err := MarshalPayload(orig)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if data[0] != TypePong {
		t.Fatalf("type byte = 0x%02x, want 0x%02x", data[0], TypePong)
	}

	msg, err := UnmarshalPayload(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	got, ok := msg.(Pong)
	if !ok {
		t.Fatalf("expected Pong, got %T", msg)
	}
	if got.TxID != txID {
		t.Errorf("TxID mismatch")
	}
	if got.Src != orig.Src {
		t.Errorf("Src = %s, want %s", got.Src, orig.Src)
	}
}

// TestPongRoundtripIPv6 tests Pong with an IPv6 source address.
func TestPongRoundtripIPv6(t *testing.T) {
	txID := NewTxID()
	orig := Pong{
		TxID: txID,
		Src:  netip.MustParseAddrPort("[2001:db8::1]:8080"),
	}

	data, err := MarshalPayload(orig)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	msg, err := UnmarshalPayload(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	got := msg.(Pong)
	if got.Src != orig.Src {
		t.Errorf("Src = %s, want %s", got.Src, orig.Src)
	}
}

// TestCallMeMaybeRoundtrip tests marshal/unmarshal of a CallMeMaybe message.
func TestCallMeMaybeRoundtrip(t *testing.T) {
	orig := CallMeMaybe{
		MyAddrs: []netip.AddrPort{
			netip.MustParseAddrPort("192.168.1.10:51820"),
			netip.MustParseAddrPort("10.0.0.5:51820"),
			netip.MustParseAddrPort("[2001:db8::1]:51820"),
			netip.MustParseAddrPort("203.0.113.42:51820"),
		},
	}

	data, err := MarshalPayload(orig)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if data[0] != TypeCallMeMaybe {
		t.Fatalf("type byte = 0x%02x, want 0x%02x", data[0], TypeCallMeMaybe)
	}

	msg, err := UnmarshalPayload(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	got, ok := msg.(CallMeMaybe)
	if !ok {
		t.Fatalf("expected CallMeMaybe, got %T", msg)
	}
	if len(got.MyAddrs) != len(orig.MyAddrs) {
		t.Fatalf("addr count = %d, want %d", len(got.MyAddrs), len(orig.MyAddrs))
	}
	for i := range got.MyAddrs {
		if got.MyAddrs[i] != orig.MyAddrs[i] {
			t.Errorf("addr[%d] = %s, want %s", i, got.MyAddrs[i], orig.MyAddrs[i])
		}
	}
}

// TestCallMeMaybeEmpty tests CallMeMaybe with zero addresses.
func TestCallMeMaybeEmpty(t *testing.T) {
	orig := CallMeMaybe{MyAddrs: nil}

	data, err := MarshalPayload(orig)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	msg, err := UnmarshalPayload(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	got := msg.(CallMeMaybe)
	if len(got.MyAddrs) != 0 {
		t.Errorf("expected 0 addrs, got %d", len(got.MyAddrs))
	}
}

// TestSealOpen tests full NaCl box seal/open cycle.
func TestSealOpen(t *testing.T) {
	// Generate two Disco keypairs.
	privA, pubA, err := key.NewDisco()
	if err != nil {
		t.Fatal(err)
	}
	privB, pubB, err := key.NewDisco()
	if err != nil {
		t.Fatal(err)
	}

	// A sends a Ping to B.
	txID := NewTxID()
	ping := Ping{TxID: txID}

	wire, err := Seal(ping, privA, pubA, pubB)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Verify it starts with magic.
	if !IsDisco(wire) {
		t.Fatal("sealed message doesn't start with disco magic")
	}

	// B opens it.
	msg, senderPub, err := Open(wire, privB)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if senderPub != pubA {
		t.Error("sender public key mismatch")
	}
	got, ok := msg.(Ping)
	if !ok {
		t.Fatalf("expected Ping, got %T", msg)
	}
	if got.TxID != txID {
		t.Error("TxID mismatch after seal/open")
	}
}

// TestSealOpen_Pong tests seal/open with a Pong message.
func TestSealOpen_Pong(t *testing.T) {
	privA, pubA, _ := key.NewDisco()
	privB, pubB, _ := key.NewDisco()

	pong := Pong{
		TxID: NewTxID(),
		Src:  netip.MustParseAddrPort("1.2.3.4:5678"),
	}

	wire, err := Seal(pong, privA, pubA, pubB)
	if err != nil {
		t.Fatal(err)
	}

	msg, _, err := Open(wire, privB)
	if err != nil {
		t.Fatal(err)
	}
	got := msg.(Pong)
	if got.TxID != pong.TxID {
		t.Error("TxID mismatch")
	}
	if got.Src != pong.Src {
		t.Errorf("Src = %s, want %s", got.Src, pong.Src)
	}
}

// TestSealOpen_CallMeMaybe tests seal/open with a CallMeMaybe message.
func TestSealOpen_CallMeMaybe(t *testing.T) {
	privA, pubA, _ := key.NewDisco()
	privB, pubB, _ := key.NewDisco()

	cmm := CallMeMaybe{
		MyAddrs: []netip.AddrPort{
			netip.MustParseAddrPort("10.0.0.1:51820"),
			netip.MustParseAddrPort("192.168.1.1:51820"),
		},
	}

	wire, err := Seal(cmm, privA, pubA, pubB)
	if err != nil {
		t.Fatal(err)
	}

	msg, _, err := Open(wire, privB)
	if err != nil {
		t.Fatal(err)
	}
	got := msg.(CallMeMaybe)
	if len(got.MyAddrs) != 2 {
		t.Fatalf("addr count = %d, want 2", len(got.MyAddrs))
	}
}

// TestOpenWrongKey verifies decryption fails with wrong key.
func TestOpenWrongKey(t *testing.T) {
	privA, pubA, _ := key.NewDisco()
	_, pubB, _ := key.NewDisco()
	privC, _, _ := key.NewDisco() // Wrong key.

	wire, err := Seal(Ping{TxID: NewTxID()}, privA, pubA, pubB)
	if err != nil {
		t.Fatal(err)
	}

	_, _, err = Open(wire, privC)
	if err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}
}

// TestOpenCorrupted verifies corrupted ciphertext is rejected.
func TestOpenCorrupted(t *testing.T) {
	privA, pubA, _ := key.NewDisco()
	privB, pubB, _ := key.NewDisco()

	wire, err := Seal(Ping{TxID: NewTxID()}, privA, pubA, pubB)
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt a byte in the ciphertext.
	wire[HeaderSize+5] ^= 0xFF

	_, _, err = Open(wire, privB)
	if err == nil {
		t.Fatal("expected error for corrupted ciphertext")
	}
}

// TestOpenBadMagic verifies bad magic prefix is rejected.
func TestOpenBadMagic(t *testing.T) {
	privA, pubA, _ := key.NewDisco()
	privB, pubB, _ := key.NewDisco()

	wire, err := Seal(Ping{TxID: NewTxID()}, privA, pubA, pubB)
	if err != nil {
		t.Fatal(err)
	}

	wire[0] = 0x00 // Corrupt magic.

	_, _, err = Open(wire, privB)
	if err == nil {
		t.Fatal("expected error for bad magic")
	}
}

// TestOpenTooShort verifies short messages are rejected.
func TestOpenTooShort(t *testing.T) {
	privB, _, _ := key.NewDisco()
	_, _, err := Open([]byte{0x01, 0x02, 0x03}, privB)
	if err == nil {
		t.Fatal("expected error for short message")
	}
}

// TestUnmarshalPayload_UnknownType verifies unknown message types are rejected.
func TestUnmarshalPayload_UnknownType(t *testing.T) {
	data := []byte{0xFF, 0x00} // Unknown type 0xFF.
	_, err := UnmarshalPayload(data)
	if err == nil {
		t.Fatal("expected error for unknown message type")
	}
}

// TestUnmarshalPayload_TooShort verifies too-short payloads are rejected.
func TestUnmarshalPayload_TooShort(t *testing.T) {
	_, err := UnmarshalPayload([]byte{0x01}) // Just type byte, no version.
	if err == nil {
		t.Fatal("expected error for too-short payload")
	}
}

// TestNewTxID verifies transaction IDs are random and non-zero.
func TestNewTxID(t *testing.T) {
	a := NewTxID()
	b := NewTxID()
	if a == b {
		t.Error("two TxIDs should not be equal")
	}
	if a == (TxID{}) {
		t.Error("TxID should not be all zeros")
	}
}

// TestParseHeader extracts header fields correctly.
func TestParseHeader(t *testing.T) {
	privA, pubA, _ := key.NewDisco()
	_, pubB, _ := key.NewDisco()

	wire, err := Seal(Ping{TxID: NewTxID()}, privA, pubA, pubB)
	if err != nil {
		t.Fatal(err)
	}

	senderPub, nonce, ciphertext, err := ParseHeader(wire)
	if err != nil {
		t.Fatal(err)
	}
	if senderPub != pubA {
		t.Error("sender pub mismatch")
	}
	if nonce == [NonceSize]byte{} {
		t.Error("nonce should not be zero")
	}
	if len(ciphertext) == 0 {
		t.Error("ciphertext should not be empty")
	}
}
