package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	// OuterFrameHeaderLen is the 6-byte vakhta-relay outer header:
	// [4-byte IPv4][2-byte big-endian UDP port][opaque UDP payload].
	OuterFrameHeaderLen = 6

	// MaxUdpPayload is the maximum IPv4 UDP datagram payload size.
	MaxUdpPayload = 65507
)

// EncodeUdpFrame packs a destination IPv4 address, port, and opaque UDP payload
// into vakhta-relay's blind WebSocket-to-UDP outer wire format.
func EncodeUdpFrame(ipv4 string, port uint16, payload []byte) ([]byte, error) {
	if port == 0 {
		return nil, errors.New("destination UDP port cannot be 0")
	}
	if len(payload) > MaxUdpPayload {
		return nil, fmt.Errorf("UDP payload exceeds %d bytes", MaxUdpPayload)
	}
	addr, err := netip.ParseAddr(ipv4)
	if err != nil || !addr.Is4() {
		return nil, fmt.Errorf("invalid IPv4 destination address: %q", ipv4)
	}
	v4 := addr.As4()
	frame := make([]byte, OuterFrameHeaderLen+len(payload))
	copy(frame[0:4], v4[:])
	binary.BigEndian.PutUint16(frame[4:6], port)
	copy(frame[6:], payload)
	return frame, nil
}

// DecodeUdpFrame unpacks vakhta-relay's blind WebSocket-to-UDP outer frame
// without inspecting the opaque Nebula/Noise ciphertext payload.
func DecodeUdpFrame(frame []byte) (string, uint16, []byte, error) {
	if len(frame) < OuterFrameHeaderLen {
		return "", 0, nil, fmt.Errorf("frame shorter than %d-byte header (%d bytes)", OuterFrameHeaderLen, len(frame))
	}
	port := binary.BigEndian.Uint16(frame[4:6])
	if port == 0 {
		return "", 0, nil, errors.New("destination UDP port cannot be 0")
	}
	payload := frame[6:]
	if len(payload) > MaxUdpPayload {
		return "", 0, nil, fmt.Errorf("UDP payload exceeds %d bytes", MaxUdpPayload)
	}
	addr := netip.AddrFrom4([4]byte{frame[0], frame[1], frame[2], frame[3]})
	out := make([]byte, len(payload))
	copy(out, payload)
	return addr.String(), port, out, nil
}
