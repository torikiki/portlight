package main

import (
	"net/netip"
	"strings"
	"unicode/utf16"
	"unsafe"
)

type wHeader struct {
	Time                  uint64
	Flags, Version        uint32
	Protocol              uint8
	_                     [3]byte
	Local, Remote         [16]byte
	LocalPort, RemotePort uint16
	Scope                 uint32
	App                   blob
	User                  uintptr
	Family                uint32
	Package               uintptr
}
type wEvent struct {
	Header wHeader
	Kind   uint32
	Drop   *struct{ ID uint64 }
}

// Copy event contents while the WFP callback still owns its buffer.
func decodeAttempt(h wHeader) (string, string, bool) {
	if h.Flags&32 == 0 || h.App.N < 4 || h.App.N > 8192 || h.App.N%2 != 0 || h.App.Data == nil {
		return "", "", false
	}
	raw := unsafe.Slice((*uint16)(h.App.Data), int(h.App.N/2))
	if raw[len(raw)-1] == 0 {
		raw = raw[:len(raw)-1]
	}
	path := string(utf16.Decode(raw))
	if path == "" || strings.ContainsAny(path, "\x00�") {
		return "", "", false
	}
	dest := "Address unavailable"
	if h.Flags&4 != 0 {
		var addr netip.Addr
		if h.Version == 0 {
			addr = netip.AddrFrom4([4]byte{h.Remote[3], h.Remote[2], h.Remote[1], h.Remote[0]})
		} else if h.Version == 1 {
			addr = netip.AddrFrom16(h.Remote)
		}
		if addr.IsValid() {
			dest = addr.String()
			if h.Flags&16 != 0 {
				dest = netip.AddrPortFrom(addr, h.RemotePort).String()
			}
		}
	}
	if h.Protocol == 6 {
		dest = "TCP   " + dest
	} else if h.Protocol == 17 {
		dest = "UDP   " + dest
	}
	return path, dest, true
}

type blob struct {
	N    uint32
	Data unsafe.Pointer
}
