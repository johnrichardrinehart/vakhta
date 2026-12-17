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
	if _, err := EncodeUdpFrame("::ffff:10.0.0.1", 4242, []byte("x")); err == nil {
		t.Fatal("expected error for IPv4-mapped IPv6")
	}
	if _, _, _, err := DecodeUdpFrame([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for truncated frame")
	}
}

func TestUdpFrameEmptyPayloadRoundtrip(t *testing.T) {
	frame, err := EncodeUdpFrame("10.77.0.10", 4242, nil)
	if err != nil {
		t.Fatalf("EncodeUdpFrame empty payload failed: %v", err)
	}
	if len(frame) != OuterFrameHeaderLen {
		t.Fatalf("empty payload frame length mismatch: got %d want %d", len(frame), OuterFrameHeaderLen)
	}
	ip, port, decoded, err := DecodeUdpFrame(frame)
	if err != nil {
		t.Fatalf("DecodeUdpFrame empty payload failed: %v", err)
	}
	if ip != "10.77.0.10" || port != 4242 {
		t.Fatalf("peer mismatch: got %s:%d", ip, port)
	}
	if len(decoded) != 0 {
		t.Fatalf("expected empty decoded payload, got %d bytes", len(decoded))
	}
}

func TestUdpFrameMaxPayloadBoundary(t *testing.T) {
	maxPayload := make([]byte, MaxUdpPayload)
	for i := range maxPayload {
		maxPayload[i] = byte(i & 0xff)
	}
	frame, err := EncodeUdpFrame("10.77.0.10", 65535, maxPayload)
	if err != nil {
		t.Fatalf("EncodeUdpFrame at MaxUdpPayload (%d) failed: %v", MaxUdpPayload, err)
	}
	if len(frame) != OuterFrameHeaderLen+MaxUdpPayload {
		t.Fatalf("unexpected frame len: got %d want %d", len(frame), OuterFrameHeaderLen+MaxUdpPayload)
	}
	ip, port, decoded, err := DecodeUdpFrame(frame)
	if err != nil {
		t.Fatalf("DecodeUdpFrame at MaxUdpPayload failed: %v", err)
	}
	if ip != "10.77.0.10" || port != 65535 || !bytes.Equal(decoded, maxPayload) {
		t.Fatalf("roundtrip mismatch at MaxUdpPayload")
	}

	oversized := make([]byte, MaxUdpPayload+1)
	if _, err := EncodeUdpFrame("10.77.0.10", 4242, oversized); err == nil {
		t.Fatalf("expected EncodeUdpFrame error for payload > %d", MaxUdpPayload)
	}
}

func TestDecodeRejectsPortZeroAndOversizedPayload(t *testing.T) {
	portZeroFrame := []byte{10, 77, 0, 10, 0, 0, 0xaa}
	if _, _, _, err := DecodeUdpFrame(portZeroFrame); err == nil {
		t.Fatal("expected DecodeUdpFrame error for port 0")
	}

	oversizedFrame := make([]byte, OuterFrameHeaderLen+MaxUdpPayload+1)
	copy(oversizedFrame[0:4], []byte{10, 77, 0, 10})
	oversizedFrame[4] = 0x10
	oversizedFrame[5] = 0x92
	if _, _, _, err := DecodeUdpFrame(oversizedFrame); err == nil {
		t.Fatalf("expected DecodeUdpFrame error for payload > %d", MaxUdpPayload)
	}
}
