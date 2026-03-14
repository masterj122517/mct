// Package stun implements a minimal STUN (RFC 5389) client for discovering
// the node's public IP and port mapping via Binding Requests.
//
// Only the subset needed for NAT traversal is implemented:
// - Binding Request (no authentication)
// - Parsing MAPPED-ADDRESS and XOR-MAPPED-ADDRESS from Binding Response
package stun

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// STUN message types (RFC 5389 §6).
const (
	// methodBinding is the STUN Binding method.
	methodBinding = 0x0001

	// classRequest is a STUN Request class (bits c0=0, c1=0).
	classRequest = 0x0000

	// classSuccessResponse is a STUN Success Response class.
	classSuccessResponse = 0x0100

	// msgTypeBindingRequest = methodBinding | classRequest
	msgTypeBindingRequest = 0x0001

	// msgTypeBindingResponse = methodBinding | classSuccessResponse
	msgTypeBindingResponse = 0x0101
)

// STUN attribute types.
const (
	attrMappedAddress    = 0x0001
	attrXORMappedAddress = 0x0020
)

// STUN magic cookie (RFC 5389 §6).
const magicCookie = 0x2112A442

// headerSize is the size of a STUN message header.
const headerSize = 20

// transactionIDSize is the size of a STUN transaction ID (96 bits).
const transactionIDSize = 12

// DefaultSTUNServers is a list of well-known public STUN servers.
var DefaultSTUNServers = []string{
	"stun.l.google.com:19302",
	"stun1.l.google.com:19302",
	"stun2.l.google.com:19302",
	"stun3.l.google.com:19302",
	"stun4.l.google.com:19302",
}

// Response holds the result of a STUN Binding Request.
type Response struct {
	// MappedAddr is the reflexive transport address observed by the STUN server.
	MappedAddr netip.AddrPort

	// ServerAddr is the STUN server that responded.
	ServerAddr string

	// RTT is the round-trip time of the request.
	RTT time.Duration
}

// Discover sends a STUN Binding Request to the given server and returns
// the reflexive address (i.e., the node's public IP:Port as seen by the server).
//
// The conn parameter is the UDP socket to use; it should be the same socket
// used for WireGuard traffic so the NAT mapping is accurate.
func Discover(conn net.PacketConn, serverAddr string) (*Response, error) {
	addr, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		return nil, fmt.Errorf("stun: resolve %q: %w", serverAddr, err)
	}

	txID, req := buildBindingRequest()

	start := time.Now()
	if _, err := conn.WriteTo(req, addr); err != nil {
		return nil, fmt.Errorf("stun: send to %s: %w", serverAddr, err)
	}

	// Set a deadline for the response.
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return nil, fmt.Errorf("stun: set deadline: %w", err)
	}
	defer conn.SetReadDeadline(time.Time{}) // Clear deadline.

	buf := make([]byte, 1024)
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		return nil, fmt.Errorf("stun: recv from %s: %w", serverAddr, err)
	}
	rtt := time.Since(start)

	mapped, err := parseBindingResponse(buf[:n], txID)
	if err != nil {
		return nil, fmt.Errorf("stun: parse response from %s: %w", serverAddr, err)
	}

	return &Response{
		MappedAddr: mapped,
		ServerAddr: serverAddr,
		RTT:        rtt,
	}, nil
}

// DiscoverAll sends STUN Binding Requests to multiple servers concurrently
// and returns all successful responses.
func DiscoverAll(conn net.PacketConn, servers []string) []Response {
	type result struct {
		resp *Response
		err  error
	}

	ch := make(chan result, len(servers))

	for _, s := range servers {
		go func(server string) {
			// Each goroutine uses its own dedicated UDP socket to avoid
			// read deadline conflicts on the shared conn.
			localAddr := conn.LocalAddr().(*net.UDPAddr)
			probe, err := net.ListenPacket("udp", fmt.Sprintf(":%d", 0))
			if err != nil {
				// Fallback: use the provided conn directly.
				// This is less accurate but still useful.
				_ = localAddr
				resp, err := Discover(conn, server)
				ch <- result{resp, err}
				return
			}
			defer probe.Close()
			resp, err := Discover(probe, server)
			ch <- result{resp, err}
		}(s)
	}

	var responses []Response
	for range servers {
		r := <-ch
		if r.err == nil && r.resp != nil {
			responses = append(responses, *r.resp)
		}
	}
	return responses
}

// GatherEndpoints discovers the node's reflexive addresses using the
// default STUN servers. Returns deduplicated addresses.
func GatherEndpoints(conn net.PacketConn) []netip.AddrPort {
	responses := DiscoverAll(conn, DefaultSTUNServers)

	seen := make(map[netip.AddrPort]bool)
	var addrs []netip.AddrPort
	for _, r := range responses {
		if !seen[r.MappedAddr] {
			seen[r.MappedAddr] = true
			addrs = append(addrs, r.MappedAddr)
		}
	}
	return addrs
}

// GetLocalEndpoints returns the local (non-loopback) IP addresses of this
// machine combined with the given port.
func GetLocalEndpoints(port uint16) []netip.AddrPort {
	var result []netip.AddrPort

	ifaces, err := net.Interfaces()
	if err != nil {
		return result
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			result = append(result, netip.AddrPortFrom(addr.Unmap(), port))
		}
	}
	return result
}

// --- wire format ---

// buildBindingRequest creates a STUN Binding Request message.
// Returns the transaction ID and the serialized message.
func buildBindingRequest() ([transactionIDSize]byte, []byte) {
	var txID [transactionIDSize]byte
	rand.Read(txID[:])

	// STUN header: Type(2) + Length(2) + MagicCookie(4) + TxID(12) = 20 bytes.
	msg := make([]byte, headerSize)
	binary.BigEndian.PutUint16(msg[0:2], msgTypeBindingRequest)
	binary.BigEndian.PutUint16(msg[2:4], 0) // No attributes, length = 0.
	binary.BigEndian.PutUint32(msg[4:8], magicCookie)
	copy(msg[8:20], txID[:])

	return txID, msg
}

// parseBindingResponse parses a STUN Binding Success Response and extracts
// the MAPPED-ADDRESS or XOR-MAPPED-ADDRESS.
func parseBindingResponse(data []byte, expectedTxID [transactionIDSize]byte) (netip.AddrPort, error) {
	if len(data) < headerSize {
		return netip.AddrPort{}, errors.New("response too short")
	}

	msgType := binary.BigEndian.Uint16(data[0:2])
	if msgType != msgTypeBindingResponse {
		return netip.AddrPort{}, fmt.Errorf("unexpected message type 0x%04x", msgType)
	}

	attrLen := binary.BigEndian.Uint16(data[2:4])
	cookie := binary.BigEndian.Uint32(data[4:8])
	if cookie != magicCookie {
		return netip.AddrPort{}, errors.New("bad magic cookie")
	}

	var txID [transactionIDSize]byte
	copy(txID[:], data[8:20])
	if txID != expectedTxID {
		return netip.AddrPort{}, errors.New("transaction ID mismatch")
	}

	// Parse attributes.
	attrs := data[headerSize:]
	if int(attrLen) > len(attrs) {
		return netip.AddrPort{}, errors.New("attribute length exceeds message")
	}
	attrs = attrs[:attrLen]

	// Prefer XOR-MAPPED-ADDRESS, fallback to MAPPED-ADDRESS.
	var mapped, xorMapped netip.AddrPort
	var foundMapped, foundXOR bool

	for len(attrs) >= 4 {
		aType := binary.BigEndian.Uint16(attrs[0:2])
		aLen := binary.BigEndian.Uint16(attrs[2:4])
		if int(aLen)+4 > len(attrs) {
			break
		}
		aVal := attrs[4 : 4+aLen]

		switch aType {
		case attrMappedAddress:
			if ap, err := parseMappedAddress(aVal); err == nil {
				mapped = ap
				foundMapped = true
			}
		case attrXORMappedAddress:
			if ap, err := parseXORMappedAddress(aVal, txID); err == nil {
				xorMapped = ap
				foundXOR = true
			}
		}

		// Advance to next attribute (4-byte aligned).
		advance := 4 + int(aLen)
		if advance%4 != 0 {
			advance += 4 - advance%4
		}
		attrs = attrs[advance:]
	}

	if foundXOR {
		return xorMapped, nil
	}
	if foundMapped {
		return mapped, nil
	}
	return netip.AddrPort{}, errors.New("no MAPPED-ADDRESS in response")
}

// parseMappedAddress parses a MAPPED-ADDRESS attribute value.
// Format: [1B reserved][1B family][2B port][4B or 16B addr]
func parseMappedAddress(val []byte) (netip.AddrPort, error) {
	if len(val) < 4 {
		return netip.AddrPort{}, errors.New("MAPPED-ADDRESS too short")
	}
	family := val[1]
	port := binary.BigEndian.Uint16(val[2:4])

	switch family {
	case 0x01: // IPv4
		if len(val) < 8 {
			return netip.AddrPort{}, errors.New("MAPPED-ADDRESS IPv4 too short")
		}
		addr := netip.AddrFrom4([4]byte(val[4:8]))
		return netip.AddrPortFrom(addr, port), nil
	case 0x02: // IPv6
		if len(val) < 20 {
			return netip.AddrPort{}, errors.New("MAPPED-ADDRESS IPv6 too short")
		}
		addr := netip.AddrFrom16([16]byte(val[4:20]))
		return netip.AddrPortFrom(addr, port), nil
	default:
		return netip.AddrPort{}, fmt.Errorf("unknown address family 0x%02x", family)
	}
}

// parseXORMappedAddress parses an XOR-MAPPED-ADDRESS attribute value.
// Like MAPPED-ADDRESS but the address and port are XOR'd with the magic cookie + txID.
func parseXORMappedAddress(val []byte, txID [transactionIDSize]byte) (netip.AddrPort, error) {
	if len(val) < 4 {
		return netip.AddrPort{}, errors.New("XOR-MAPPED-ADDRESS too short")
	}
	family := val[1]
	xPort := binary.BigEndian.Uint16(val[2:4])
	port := xPort ^ uint16(magicCookie>>16)

	switch family {
	case 0x01: // IPv4
		if len(val) < 8 {
			return netip.AddrPort{}, errors.New("XOR-MAPPED-ADDRESS IPv4 too short")
		}
		var xAddr [4]byte
		copy(xAddr[:], val[4:8])
		var cookieBytes [4]byte
		binary.BigEndian.PutUint32(cookieBytes[:], magicCookie)
		for i := range xAddr {
			xAddr[i] ^= cookieBytes[i]
		}
		addr := netip.AddrFrom4(xAddr)
		return netip.AddrPortFrom(addr, port), nil
	case 0x02: // IPv6
		if len(val) < 20 {
			return netip.AddrPort{}, errors.New("XOR-MAPPED-ADDRESS IPv6 too short")
		}
		var xAddr [16]byte
		copy(xAddr[:], val[4:20])
		// XOR with magic cookie (first 4 bytes) + txID (next 12 bytes).
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[:4], magicCookie)
		copy(mask[4:16], txID[:])
		for i := range xAddr {
			xAddr[i] ^= mask[i]
		}
		addr := netip.AddrFrom16(xAddr)
		return netip.AddrPortFrom(addr, port), nil
	default:
		return netip.AddrPort{}, fmt.Errorf("unknown address family 0x%02x", family)
	}
}

// IsSTUN reports whether the given data looks like a STUN message.
// STUN messages have the first two bits as 0b00 (RFC 5389 §6).
func IsSTUN(data []byte) bool {
	if len(data) < headerSize {
		return false
	}
	// First two bits must be 0.
	return data[0]&0xC0 == 0
}
