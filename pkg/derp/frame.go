package derp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Frame header is 5 bytes: [1B type][4B big-endian payload length].
const frameHeaderSize = 5

var (
	ErrFrameTooLarge = errors.New("derp: frame payload too large")
	ErrShortRead     = errors.New("derp: short read")
)

// WriteFrame writes a DERP frame to w: [1B type][4B len][payload].
func WriteFrame(w io.Writer, ft FrameType, payload []byte) error {
	if len(payload) > MaxPacketSize {
		return ErrFrameTooLarge
	}
	var hdr [frameHeaderSize]byte
	hdr[0] = byte(ft)
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("derp: write frame header: %w", err)
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return fmt.Errorf("derp: write frame payload: %w", err)
		}
	}
	return nil
}

// ReadFrameHeader reads the 5-byte frame header from r.
// Returns the frame type and payload length.
func ReadFrameHeader(r io.Reader) (FrameType, uint32, error) {
	var hdr [frameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, err
	}
	ft := FrameType(hdr[0])
	length := binary.BigEndian.Uint32(hdr[1:5])
	if length > MaxPacketSize {
		return ft, length, ErrFrameTooLarge
	}
	return ft, length, nil
}

// ReadFrame reads a complete DERP frame (header + payload) from r.
// The returned payload slice is freshly allocated.
func ReadFrame(r io.Reader) (FrameType, []byte, error) {
	ft, length, err := ReadFrameHeader(r)
	if err != nil {
		return 0, nil, err
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return ft, nil, fmt.Errorf("derp: read frame payload: %w", err)
		}
	}
	return ft, payload, nil
}

// ReadFrameInto reads a complete DERP frame into a pre-allocated buffer.
// The buffer must be at least MaxPacketSize bytes.
// Returns the frame type and the number of payload bytes read.
func ReadFrameInto(r io.Reader, buf []byte) (FrameType, int, error) {
	ft, length, err := ReadFrameHeader(r)
	if err != nil {
		return 0, 0, err
	}
	if int(length) > len(buf) {
		return ft, 0, ErrFrameTooLarge
	}
	if length > 0 {
		if _, err := io.ReadFull(r, buf[:length]); err != nil {
			return ft, 0, fmt.Errorf("derp: read frame payload: %w", err)
		}
	}
	return ft, int(length), nil
}

// WriteServerKey writes the FrameServerKey frame:
// payload = [8B magic "DERP🔑"][32B server public key].
func WriteServerKey(w io.Writer, serverPub [32]byte) error {
	var payload [40]byte
	copy(payload[:8], ServerKeyMagic[:])
	copy(payload[8:40], serverPub[:])
	return WriteFrame(w, FrameServerKey, payload[:])
}

// ParseServerKey parses a FrameServerKey payload.
// Returns the server's 32-byte public key.
func ParseServerKey(payload []byte) ([32]byte, error) {
	var pub [32]byte
	if len(payload) < 40 {
		return pub, fmt.Errorf("derp: server key payload too short: %d", len(payload))
	}
	var magic [8]byte
	copy(magic[:], payload[:8])
	if magic != ServerKeyMagic {
		return pub, fmt.Errorf("derp: bad server key magic: %x", magic)
	}
	copy(pub[:], payload[8:40])
	return pub, nil
}

// WriteSendPacket writes a FrameSendPacket frame:
// payload = [32B destination public key][data].
func WriteSendPacket(w io.Writer, dstPub [32]byte, data []byte) error {
	payload := make([]byte, 32+len(data))
	copy(payload[:32], dstPub[:])
	copy(payload[32:], data)
	return WriteFrame(w, FrameSendPacket, payload)
}

// ParseSendPacket parses a FrameSendPacket payload.
// Returns the destination public key and the packet data.
func ParseSendPacket(payload []byte) (dst [32]byte, data []byte, err error) {
	if len(payload) < 32 {
		return dst, nil, fmt.Errorf("derp: send packet payload too short: %d", len(payload))
	}
	copy(dst[:], payload[:32])
	data = payload[32:]
	return dst, data, nil
}

// WriteRecvPacket writes a FrameRecvPacket frame:
// payload = [32B source public key][data].
func WriteRecvPacket(w io.Writer, srcPub [32]byte, data []byte) error {
	payload := make([]byte, 32+len(data))
	copy(payload[:32], srcPub[:])
	copy(payload[32:], data)
	return WriteFrame(w, FrameRecvPacket, payload)
}

// ParseRecvPacket parses a FrameRecvPacket payload.
// Returns the source public key and the packet data.
func ParseRecvPacket(payload []byte) (src [32]byte, data []byte, err error) {
	if len(payload) < 32 {
		return src, nil, fmt.Errorf("derp: recv packet payload too short: %d", len(payload))
	}
	copy(src[:], payload[:32])
	data = payload[32:]
	return src, data, nil
}

// WritePeerGone writes a FramePeerGone frame:
// payload = [32B public key][1B reason].
func WritePeerGone(w io.Writer, pub [32]byte, reason PeerGoneReason) error {
	var payload [33]byte
	copy(payload[:32], pub[:])
	payload[32] = byte(reason)
	return WriteFrame(w, FramePeerGone, payload[:])
}

// ParsePeerGone parses a FramePeerGone payload.
func ParsePeerGone(payload []byte) (pub [32]byte, reason PeerGoneReason, err error) {
	if len(payload) < 32 {
		return pub, 0, fmt.Errorf("derp: peer gone payload too short: %d", len(payload))
	}
	copy(pub[:], payload[:32])
	if len(payload) > 32 {
		reason = PeerGoneReason(payload[32])
	}
	return pub, reason, nil
}

// WritePing writes a FramePing with an 8-byte ping data.
func WritePing(w io.Writer, data [8]byte) error {
	return WriteFrame(w, FramePing, data[:])
}

// WritePong writes a FramePong echoing the ping data.
func WritePong(w io.Writer, data [8]byte) error {
	return WriteFrame(w, FramePong, data[:])
}

// WriteKeepAlive writes an empty FrameKeepAlive frame.
func WriteKeepAlive(w io.Writer) error {
	return WriteFrame(w, FrameKeepAlive, nil)
}

// WriteNotePreferred writes a FrameNotePreferred frame.
// preferred=true means this is the client's home DERP.
func WriteNotePreferred(w io.Writer, preferred bool) error {
	var b byte
	if preferred {
		b = 1
	}
	return WriteFrame(w, FrameNotePreferred, []byte{b})
}

// WriteHealth writes a FrameHealth frame with an optional problem description.
// An empty string means healthy.
func WriteHealth(w io.Writer, problem string) error {
	return WriteFrame(w, FrameHealth, []byte(problem))
}

// WriteRestarting writes a FrameRestarting frame.
func WriteRestarting(w io.Writer, reconnectMs, tryForMs int32) error {
	var payload [8]byte
	binary.BigEndian.PutUint32(payload[0:4], uint32(reconnectMs))
	binary.BigEndian.PutUint32(payload[4:8], uint32(tryForMs))
	return WriteFrame(w, FrameRestarting, payload[:])
}
