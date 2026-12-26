package main

import (
	"encoding/binary"
	"net/netip"
)

// Both MIB_TCPROW and MIB_TCP6ROW have the state first. Scoped IPv6,
// loopback and non-established connections are deliberately excluded.
func statsRow(e endpoint) (row [52]byte, v6, ok bool) {
	if e.State != "Established" || !requestFor("resolve", e).valid() {
		return
	}
	l, r := netip.MustParseAddr(e.Local), netip.MustParseAddr(e.Remote)
	v6 = l.Is6()
	n := 4
	if v6 {
		n = 20
	}
	binary.LittleEndian.PutUint32(row[:], 5)
	copy(row[4:], l.AsSlice())
	binary.BigEndian.PutUint16(row[4+n:], e.Port)
	copy(row[8+n:], r.AsSlice())
	binary.BigEndian.PutUint16(row[8+2*n:], e.Peer)
	return row, v6, true
}
