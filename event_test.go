package main

import (
	"testing"
	"unicode/utf16"
	"unsafe"
)

func TestEventDecoding(t *testing.T) {
	path := "\\device\\harddiskvolume3\\Apps\\Recorder.exe"
	raw := append(utf16.Encode([]rune(path)), 0)
	h := wHeader{Flags: 309, Version: 0, Protocol: 6, Remote: [16]byte{42, 113, 0, 203}, RemotePort: 443, App: blob{uint32(2 * len(raw)), unsafe.Pointer(&raw[0])}}
	if p, d, ok := decodeAttempt(h); !ok || p != path || d != "TCP   203.0.113.42:443" {
		t.Fatal(p, d, ok)
	}
	h.Version = 1
	h.Remote = [16]byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	h.Protocol = 17
	h.App.N -= 2
	if p, d, ok := decodeAttempt(h); !ok || p != path || d != "UDP   [2001:db8::1]:443" {
		t.Fatal(p, d, ok)
	}
	raw[6] = 0
	if _, _, ok := decodeAttempt(h); ok {
		t.Fatal("embedded null")
	}
	h.App.N = 1
	if _, _, ok := decodeAttempt(h); ok {
		t.Fatal("short buffer")
	}
}
