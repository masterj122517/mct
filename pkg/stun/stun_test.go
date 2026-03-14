package stun

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// TestBuildBindingRequest verifies the STUN Binding Request wire format.
func TestBuildBindingRequest(t *testing.T) {
	txID, msg := buildBindingRequest()

	if len(msg) != headerSize {
		t.Fatalf("expected %d bytes, got %d", headerSize, len(msg))
	}

	// Check message type = Binding Request (0x0001).
	msgType := binary.BigEndian.Uint16(msg[0:2])
	if msgType != msgTypeBindingRequest {
		t.Errorf("message type = 0x%04x, want 0x%04x", msgType, msgTypeBindingRequest)
	}

	// Check attributes length = 0.
	attrLen := binary.BigEndian.Uint16(msg[2:4])
	if attrLen != 0 {
		t.Errorf("attributes length = %d, want 0", attrLen)
	}

	// Check magic cookie.
	cookie := binary.BigEndian.Uint32(msg[4:8])
	if cookie != magicCookie {
		t.Errorf("magic cookie = 0x%08x, want 0x%08x", cookie, magicCookie)
	}

	// Check transaction ID is embedded correctly.
	var gotTxID [transactionIDSize]byte
	copy(gotTxID[:], msg[8:20])
	if gotTxID != txID {
		t.Error("transaction ID mismatch")
	}
}

// TestParseBindingResponse_XORMappedAddress tests parsing a Binding Response
// with an XOR-MAPPED-ADDRESS attribute (IPv4).
func TestParseBindingResponse_XORMappedAddress(t *testing.T) {
	txID := [transactionIDSize]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
	wantAddr := netip.MustParseAddrPort("203.0.113.42:12345")

	// Build a Binding Response with XOR-MAPPED-ADDRESS.
	resp := buildTestResponse(t, txID, wantAddr, true)

	got, err := parseBindingResponse(resp, txID)
	if err != nil {
		t.Fatalf("parseBindingResponse: %v", err)
	}
	if got != wantAddr {
		t.Errorf("got %s, want %s", got, wantAddr)
	}
}

// TestParseBindingResponse_MappedAddress tests parsing with plain MAPPED-ADDRESS.
func TestParseBindingResponse_MappedAddress(t *testing.T) {
	txID := [transactionIDSize]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	wantAddr := netip.MustParseAddrPort("192.168.1.1:54321")

	resp := buildTestResponse(t, txID, wantAddr, false)

	got, err := parseBindingResponse(resp, txID)
	if err != nil {
		t.Fatalf("parseBindingResponse: %v", err)
	}
	if got != wantAddr {
		t.Errorf("got %s, want %s", got, wantAddr)
	}
}

// TestParseBindingResponse_XORMappedIPv6 tests XOR-MAPPED-ADDRESS with IPv6.
func TestParseBindingResponse_XORMappedIPv6(t *testing.T) {
	txID := [transactionIDSize]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0}
	wantAddr := netip.MustParseAddrPort("[2001:db8::1]:8080")

	resp := buildTestResponseIPv6(t, txID, wantAddr, true)

	got, err := parseBindingResponse(resp, txID)
	if err != nil {
		t.Fatalf("parseBindingResponse: %v", err)
	}
	if got != wantAddr {
		t.Errorf("got %s, want %s", got, wantAddr)
	}
}

// TestParseBindingResponse_BadMagic tests that a bad magic cookie is rejected.
func TestParseBindingResponse_BadMagic(t *testing.T) {
	txID := [transactionIDSize]byte{}
	resp := make([]byte, headerSize)
	binary.BigEndian.PutUint16(resp[0:2], msgTypeBindingResponse)
	binary.BigEndian.PutUint16(resp[2:4], 0)
	binary.BigEndian.PutUint32(resp[4:8], 0xDEADBEEF) // Bad cookie.
	copy(resp[8:20], txID[:])

	_, err := parseBindingResponse(resp, txID)
	if err == nil {
		t.Fatal("expected error for bad magic cookie")
	}
}

// TestParseBindingResponse_TxIDMismatch tests that a wrong transaction ID is rejected.
func TestParseBindingResponse_TxIDMismatch(t *testing.T) {
	txID := [transactionIDSize]byte{0x01}
	wrongTxID := [transactionIDSize]byte{0x02}
	wantAddr := netip.MustParseAddrPort("1.2.3.4:5678")

	resp := buildTestResponse(t, txID, wantAddr, true)

	_, err := parseBindingResponse(resp, wrongTxID)
	if err == nil {
		t.Fatal("expected error for transaction ID mismatch")
	}
}

// TestParseBindingResponse_NoAttributes tests that missing attributes returns an error.
func TestParseBindingResponse_NoAttributes(t *testing.T) {
	txID := [transactionIDSize]byte{}
	resp := make([]byte, headerSize)
	binary.BigEndian.PutUint16(resp[0:2], msgTypeBindingResponse)
	binary.BigEndian.PutUint16(resp[2:4], 0) // No attributes.
	binary.BigEndian.PutUint32(resp[4:8], magicCookie)
	copy(resp[8:20], txID[:])

	_, err := parseBindingResponse(resp, txID)
	if err == nil {
		t.Fatal("expected error for no attributes")
	}
}

// TestIsSTUN verifies STUN message detection.
func TestIsSTUN(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"valid binding request", func() []byte {
			_, msg := buildBindingRequest()
			return msg
		}(), true},
		{"too short", []byte{0x00}, false},
		{"wireguard packet (first byte 0x04)", append([]byte{0x04}, make([]byte, 19)...), true}, // Actually 0x04 has bits 00, so it's ambiguous; that's fine, real disambiguation uses more checks.
		{"first two bits set (0xC0)", append([]byte{0xC0}, make([]byte, 19)...), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsSTUN(tt.data)
			if got != tt.want {
				t.Errorf("IsSTUN = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestGetLocalEndpoints verifies that local endpoint gathering returns addresses.
func TestGetLocalEndpoints(t *testing.T) {
	addrs := GetLocalEndpoints(51820)
	// We should get at least one address on most systems.
	// In CI this might be empty, so just verify no panic.
	t.Logf("found %d local endpoints", len(addrs))
	for _, a := range addrs {
		t.Logf("  %s", a)
		if !a.IsValid() {
			t.Error("invalid address returned")
		}
	}
}

// --- test helpers ---

// buildTestResponse builds a STUN Binding Response with a MAPPED-ADDRESS
// or XOR-MAPPED-ADDRESS for IPv4.
func buildTestResponse(t *testing.T, txID [transactionIDSize]byte, addr netip.AddrPort, xor bool) []byte {
	t.Helper()

	ip := addr.Addr()
	port := addr.Port()
	ip4 := ip.As4()

	var attrType uint16
	var attrVal []byte

	if xor {
		attrType = attrXORMappedAddress
		// XOR the port with the top 16 bits of magic cookie.
		xPort := port ^ uint16(magicCookie>>16)
		// XOR the IP with the magic cookie.
		var cookieBytes [4]byte
		binary.BigEndian.PutUint32(cookieBytes[:], magicCookie)
		var xAddr [4]byte
		for i := range ip4 {
			xAddr[i] = ip4[i] ^ cookieBytes[i]
		}
		attrVal = make([]byte, 8)
		attrVal[0] = 0x00 // reserved
		attrVal[1] = 0x01 // family IPv4
		binary.BigEndian.PutUint16(attrVal[2:4], xPort)
		copy(attrVal[4:8], xAddr[:])
	} else {
		attrType = attrMappedAddress
		attrVal = make([]byte, 8)
		attrVal[0] = 0x00
		attrVal[1] = 0x01
		binary.BigEndian.PutUint16(attrVal[2:4], port)
		copy(attrVal[4:8], ip4[:])
	}

	// Build attribute TLV.
	attr := make([]byte, 4+len(attrVal))
	binary.BigEndian.PutUint16(attr[0:2], attrType)
	binary.BigEndian.PutUint16(attr[2:4], uint16(len(attrVal)))
	copy(attr[4:], attrVal)

	// Build header.
	msg := make([]byte, headerSize+len(attr))
	binary.BigEndian.PutUint16(msg[0:2], msgTypeBindingResponse)
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(attr)))
	binary.BigEndian.PutUint32(msg[4:8], magicCookie)
	copy(msg[8:20], txID[:])
	copy(msg[headerSize:], attr)

	return msg
}

// buildTestResponseIPv6 builds a STUN Binding Response for IPv6.
func buildTestResponseIPv6(t *testing.T, txID [transactionIDSize]byte, addr netip.AddrPort, xor bool) []byte {
	t.Helper()

	ip := addr.Addr()
	port := addr.Port()
	ip16 := ip.As16()

	var attrType uint16
	var attrVal []byte

	if xor {
		attrType = attrXORMappedAddress
		xPort := port ^ uint16(magicCookie>>16)
		// XOR with magic cookie (4 bytes) + txID (12 bytes).
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[:4], magicCookie)
		copy(mask[4:16], txID[:])
		var xAddr [16]byte
		for i := range ip16 {
			xAddr[i] = ip16[i] ^ mask[i]
		}
		attrVal = make([]byte, 20)
		attrVal[0] = 0x00
		attrVal[1] = 0x02 // family IPv6
		binary.BigEndian.PutUint16(attrVal[2:4], xPort)
		copy(attrVal[4:20], xAddr[:])
	} else {
		attrType = attrMappedAddress
		attrVal = make([]byte, 20)
		attrVal[0] = 0x00
		attrVal[1] = 0x02
		binary.BigEndian.PutUint16(attrVal[2:4], port)
		copy(attrVal[4:20], ip16[:])
	}

	attr := make([]byte, 4+len(attrVal))
	binary.BigEndian.PutUint16(attr[0:2], attrType)
	binary.BigEndian.PutUint16(attr[2:4], uint16(len(attrVal)))
	copy(attr[4:], attrVal)

	msg := make([]byte, headerSize+len(attr))
	binary.BigEndian.PutUint16(msg[0:2], msgTypeBindingResponse)
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(attr)))
	binary.BigEndian.PutUint32(msg[4:8], magicCookie)
	copy(msg[8:20], txID[:])
	copy(msg[headerSize:], attr)

	return msg
}
