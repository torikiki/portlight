package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

type property struct {
	k string
	v any
}

func (c change) properties() []property {
	if c.valid() != nil || c.Action != "block" {
		return nil
	}
	p := []property{{"Name", c.key()}, {"Description", marker}}
	if c.Path != "" {
		p = append(p, property{"ApplicationName", c.Path})
	}
	if c.TCP > 0 {
		p = append(p, property{"Protocol", 6}, property{"RemotePorts", number(int(c.TCP))})
	} else {
		p = append(p, property{"Protocol", 256})
	}
	host := c.IP
	if host == "" {
		host = "*"
	}
	return append(p, property{"RemoteAddresses", host}, property{"Direction", 2}, property{"Profiles", 0x7fffffff}, property{"Action", 0}, property{"Enabled", true})
}
func targetText(ip string, port uint16) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	return netip.AddrPortFrom(addr, port).String()
}
func typedTarget(query string) (change, bool) {
	ap, e := netip.ParseAddrPort(strings.TrimSpace(query))
	if e != nil || ap.Port() == 0 {
		return change{}, false
	}
	c := change{Action: "block", IP: ap.Addr().String(), TCP: ap.Port()}
	return c, c.valid() == nil
}

type connectionRequest struct {
	Op            string
	PID           uint32
	Local, Remote string
	Port, Peer    uint16
}

func requestFor(op string, e endpoint) connectionRequest {
	if e.Proto != "TCP" {
		return connectionRequest{}
	}
	return connectionRequest{op, e.PID, e.Local, e.Remote, e.Port, e.Peer}
}
func (q connectionRequest) valid() bool {
	if q.PID == 0 || q.Port == 0 || q.Peer == 0 || !validHost(q.Remote) {
		return false
	}
	l, err := netip.ParseAddr(q.Local)
	if err != nil || l.IsUnspecified() || l.IsLoopback() || l.IsMulticast() || l.Zone() != "" || l.Is4In6() || l.String() != q.Local {
		return false
	}
	if l.Is4() != netip.MustParseAddr(q.Remote).Is4() {
		return false
	}
	switch q.Op {
	case "disconnect":
		return l.Is4()
	case "endpoint", "resolve":
		return true
	}
	return false
}
func (q connectionRequest) matches(rows []endpoint) bool {
	if !q.valid() {
		return false
	}
	for _, e := range rows {
		if requestFor(q.Op, e) == q && (q.Op != "disconnect" || e.State == "Established") {
			return true
		}
	}
	return false
}

// IPv4 MIB_TCPROW. A TCP socket is identified by both addresses and both ports.
// State and IP helper table DWORDs have different byte-order conventions.
func (q connectionRequest) deleteRow() ([20]byte, bool) {
	var row [20]byte
	if !q.valid() || q.Op != "disconnect" {
		return row, false
	}
	binary.LittleEndian.PutUint32(row[0:4], 12) // MIB_TCP_STATE_DELETE_TCB
	copy(row[4:8], netip.MustParseAddr(q.Local).AsSlice())
	binary.BigEndian.PutUint16(row[8:10], q.Port)
	copy(row[12:16], netip.MustParseAddr(q.Remote).AsSlice())
	binary.BigEndian.PutUint16(row[16:18], q.Peer)
	return row, true
}
func (r rule) matchesEndpoint(e endpoint) bool {
	return r.Enabled && r.TCP != 0 && e.Proto == "TCP" && r.TCP == e.Peer && r.IP == e.Remote && (r.Path == "" || strings.EqualFold(r.Path, e.Path))
}
