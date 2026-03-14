package derp

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestWriteReadFrame(t *testing.T) {
	tests := []struct {
		name    string
		ft      FrameType
		payload []byte
	}{
		{"empty_payload", FrameKeepAlive, nil},
		{"small_payload", FrameSendPacket, []byte("hello")},
		{"32_byte_payload", FrameServerKey, bytes.Repeat([]byte{0xab}, 32)},
		{"max_reasonable", FrameRecvPacket, bytes.Repeat([]byte{0xff}, 1024)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteFrame(&buf, tt.ft, tt.payload); err != nil {
				t.Fatalf("WriteFrame: %v", err)
			}

			// Verify raw wire format.
			raw := buf.Bytes()
			if raw[0] != byte(tt.ft) {
				t.Errorf("frame type: got %d, want %d", raw[0], tt.ft)
			}
			payloadLen := binary.BigEndian.Uint32(raw[1:5])
			if int(payloadLen) != len(tt.payload) {
				t.Errorf("payload length: got %d, want %d", payloadLen, len(tt.payload))
			}

			// Read it back.
			ft, payload, err := ReadFrame(&buf)
			if err != nil {
				t.Fatalf("ReadFrame: %v", err)
			}
			if ft != tt.ft {
				t.Errorf("frame type: got %s, want %s", ft, tt.ft)
			}
			if !bytes.Equal(payload, tt.payload) {
				t.Errorf("payload mismatch")
			}
		})
	}
}

func TestWriteReadFrameInto(t *testing.T) {
	var buf bytes.Buffer
	data := []byte("test payload data")
	if err := WriteFrame(&buf, FrameRecvPacket, data); err != nil {
		t.Fatal(err)
	}

	readBuf := make([]byte, MaxPacketSize)
	ft, n, err := ReadFrameInto(&buf, readBuf)
	if err != nil {
		t.Fatal(err)
	}
	if ft != FrameRecvPacket {
		t.Errorf("got frame type %s, want RecvPacket", ft)
	}
	if !bytes.Equal(readBuf[:n], data) {
		t.Errorf("data mismatch")
	}
}

func TestFrameTooLarge(t *testing.T) {
	huge := make([]byte, MaxPacketSize+1)
	var buf bytes.Buffer
	err := WriteFrame(&buf, FrameSendPacket, huge)
	if err != ErrFrameTooLarge {
		t.Errorf("expected ErrFrameTooLarge, got %v", err)
	}
}

func TestServerKeyRoundtrip(t *testing.T) {
	var pub [32]byte
	for i := range pub {
		pub[i] = byte(i)
	}

	var buf bytes.Buffer
	if err := WriteServerKey(&buf, pub); err != nil {
		t.Fatal(err)
	}

	ft, payload, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if ft != FrameServerKey {
		t.Fatalf("expected FrameServerKey, got %s", ft)
	}

	gotPub, err := ParseServerKey(payload)
	if err != nil {
		t.Fatal(err)
	}
	if gotPub != pub {
		t.Errorf("public key mismatch")
	}
}

func TestServerKeyBadMagic(t *testing.T) {
	payload := make([]byte, 40)
	copy(payload[:8], []byte("BADMAGIC"))
	_, err := ParseServerKey(payload)
	if err == nil {
		t.Fatal("expected error for bad magic")
	}
}

func TestSendPacketRoundtrip(t *testing.T) {
	var dst [32]byte
	for i := range dst {
		dst[i] = byte(i + 100)
	}
	data := []byte("encrypted wireguard packet data")

	var buf bytes.Buffer
	if err := WriteSendPacket(&buf, dst, data); err != nil {
		t.Fatal(err)
	}

	ft, payload, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if ft != FrameSendPacket {
		t.Fatalf("expected FrameSendPacket, got %s", ft)
	}

	gotDst, gotData, err := ParseSendPacket(payload)
	if err != nil {
		t.Fatal(err)
	}
	if gotDst != dst {
		t.Errorf("dst key mismatch")
	}
	if !bytes.Equal(gotData, data) {
		t.Errorf("data mismatch")
	}
}

func TestRecvPacketRoundtrip(t *testing.T) {
	var src [32]byte
	for i := range src {
		src[i] = byte(i + 50)
	}
	data := []byte("relayed data")

	var buf bytes.Buffer
	if err := WriteRecvPacket(&buf, src, data); err != nil {
		t.Fatal(err)
	}

	ft, payload, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if ft != FrameRecvPacket {
		t.Fatalf("expected FrameRecvPacket, got %s", ft)
	}

	gotSrc, gotData, err := ParseRecvPacket(payload)
	if err != nil {
		t.Fatal(err)
	}
	if gotSrc != src {
		t.Errorf("src key mismatch")
	}
	if !bytes.Equal(gotData, data) {
		t.Errorf("data mismatch")
	}
}

func TestPeerGoneRoundtrip(t *testing.T) {
	var pub [32]byte
	pub[0] = 0xAA

	var buf bytes.Buffer
	if err := WritePeerGone(&buf, pub, PeerGoneNotHere); err != nil {
		t.Fatal(err)
	}

	ft, payload, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if ft != FramePeerGone {
		t.Fatalf("expected FramePeerGone, got %s", ft)
	}

	gotPub, reason, err := ParsePeerGone(payload)
	if err != nil {
		t.Fatal(err)
	}
	if gotPub != pub {
		t.Errorf("pub key mismatch")
	}
	if reason != PeerGoneNotHere {
		t.Errorf("reason: got %d, want %d", reason, PeerGoneNotHere)
	}
}

func TestPingPongRoundtrip(t *testing.T) {
	data := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}

	var buf bytes.Buffer
	if err := WritePing(&buf, data); err != nil {
		t.Fatal(err)
	}

	ft, payload, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if ft != FramePing {
		t.Fatalf("expected FramePing, got %s", ft)
	}
	if len(payload) != 8 {
		t.Fatalf("ping payload length: %d", len(payload))
	}
	var got [8]byte
	copy(got[:], payload)
	if got != data {
		t.Errorf("ping data mismatch")
	}

	// Write pong.
	buf.Reset()
	if err := WritePong(&buf, data); err != nil {
		t.Fatal(err)
	}
	ft, payload, err = ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if ft != FramePong {
		t.Fatalf("expected FramePong, got %s", ft)
	}
	copy(got[:], payload)
	if got != data {
		t.Errorf("pong data mismatch")
	}
}

func TestKeepAlive(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteKeepAlive(&buf); err != nil {
		t.Fatal(err)
	}

	ft, payload, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if ft != FrameKeepAlive {
		t.Fatalf("expected FrameKeepAlive, got %s", ft)
	}
	if len(payload) != 0 {
		t.Errorf("keepalive should have empty payload, got %d bytes", len(payload))
	}
}

func TestNotePreferred(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteNotePreferred(&buf, true); err != nil {
		t.Fatal(err)
	}

	ft, payload, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if ft != FrameNotePreferred {
		t.Fatalf("expected FrameNotePreferred, got %s", ft)
	}
	if len(payload) != 1 || payload[0] != 1 {
		t.Errorf("expected preferred=true")
	}

	buf.Reset()
	if err := WriteNotePreferred(&buf, false); err != nil {
		t.Fatal(err)
	}
	ft, payload, err = ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if payload[0] != 0 {
		t.Errorf("expected preferred=false")
	}
}

func TestRestartingRoundtrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteRestarting(&buf, 5000, 30000); err != nil {
		t.Fatal(err)
	}

	ft, payload, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if ft != FrameRestarting {
		t.Fatalf("expected FrameRestarting, got %s", ft)
	}
	if len(payload) != 8 {
		t.Fatalf("payload length: %d", len(payload))
	}
	reconnect := int32(binary.BigEndian.Uint32(payload[0:4]))
	tryFor := int32(binary.BigEndian.Uint32(payload[4:8]))
	if reconnect != 5000 {
		t.Errorf("reconnect: got %d, want 5000", reconnect)
	}
	if tryFor != 30000 {
		t.Errorf("tryFor: got %d, want 30000", tryFor)
	}
}

func TestFrameTypeString(t *testing.T) {
	tests := []struct {
		ft   FrameType
		want string
	}{
		{FrameServerKey, "ServerKey"},
		{FrameClientInfo, "ClientInfo"},
		{FrameServerInfo, "ServerInfo"},
		{FrameSendPacket, "SendPacket"},
		{FrameRecvPacket, "RecvPacket"},
		{FrameKeepAlive, "KeepAlive"},
		{FramePeerGone, "PeerGone"},
		{FramePing, "Ping"},
		{FramePong, "Pong"},
		{FrameHealth, "Health"},
		{FrameRestarting, "Restarting"},
		{FrameType(0xFF), "Unknown"},
	}
	for _, tt := range tests {
		if got := tt.ft.String(); got != tt.want {
			t.Errorf("%d.String() = %q, want %q", tt.ft, got, tt.want)
		}
	}
}

func TestMultipleFrames(t *testing.T) {
	// Write multiple frames to one buffer and read them back.
	var buf bytes.Buffer

	WriteKeepAlive(&buf)
	WritePing(&buf, [8]byte{1, 2, 3, 4, 5, 6, 7, 8})
	WriteKeepAlive(&buf)

	// Read frame 1.
	ft, _, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if ft != FrameKeepAlive {
		t.Errorf("frame 1: got %s, want KeepAlive", ft)
	}

	// Read frame 2.
	ft, payload, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if ft != FramePing {
		t.Errorf("frame 2: got %s, want Ping", ft)
	}
	if len(payload) != 8 {
		t.Errorf("frame 2 payload: got %d bytes", len(payload))
	}

	// Read frame 3.
	ft, _, err = ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if ft != FrameKeepAlive {
		t.Errorf("frame 3: got %s, want KeepAlive", ft)
	}
}
