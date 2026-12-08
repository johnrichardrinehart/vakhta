package main

import (
	"bytes"
	"testing"
)

func TestEncodeDecodeUdpFrameRoundtrip(t *testing.T) {
	payload := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02}
	frame, err := EncodeUdpFrame("10.77.0.10", 4242, payload)
	if err != nil {
		t.Fatalf("EncodeUdpFrame failed: %v", err)
	}
	expectedPrefix := []byte{10, 77, 0, 10, 0x10, 0x92}
	if !bytes.Equal(frame[:6], expectedPrefix) {
		t.Fatalf("header mismatch: got %x want %x", frame[:6], expectedPrefix)
	}

	ip, port, decoded, err := DecodeUdpFrame(frame)
	if err != nil {
		t.Fatalf("DecodeUdpFrame failed: %v", err)
	}
	if ip != "10.77.0.10" || port != 4242 {
		t.Fatalf("peer mismatch: got %s:%d", ip, port)
	}
	if !bytes.Equal(decoded, payload) {
		t.Fatalf("payload mismatch: got %x want %x", decoded, payload)
	}
}

func TestEncodeRejectsInvalidInputs(t *testing.T) {
	if _, err := EncodeUdpFrame("10.77.0.10", 0, []byte("x")); err == nil {
		t.Fatal("expected error for port 0")
	}
	if _, err := EncodeUdpFrame("::1", 4242, []byte("x")); err == nil {
		t.Fatal("expected error for IPv6")
	}
	if _, _, _, err := DecodeUdpFrame([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for truncated frame")
	}
}
