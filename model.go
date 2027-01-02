package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
)

type endpoint struct {
	Direction                                     int
	App, Path, Proto, State, Local, Remote, Scope string
	PID                                           uint32
	Port, Peer                                    uint16
}
type record struct {
	endpoint
	At int64
}
type rate struct{ Down, Up int64 }
type traffic struct{ Down, Up uint64 }
type rule struct {
	Path, IP string
	Enabled  bool
	TCP      uint16
}
type policy struct {
	Revision uint64
	Catalog  []item
	Rules    []rule
	Warning  string
	Checked  int64
}
type snapshot struct {
	facts
	Started, Now int64
	Live         []endpoint
	Events       []record
	Alerts       []record
	Graph        []rate
	Total        traffic
	Policy       policy
	Trouble      string
	Notify       bool
}

// One of the Windows socket tables. Each can fail to load on its own.
type socketTable struct{ udp, v6 bool }

var socketTables = []socketTable{{false, false}, {false, true}, {true, false}, {true, true}}

func tableOf(e endpoint) socketTable {
	return socketTable{e.Proto == "UDP", strings.Contains(e.Local, ":")}
}

type monitor struct {
	firstSeen map[string]int64
	snapshot
	sockets  []endpoint // last known sockets, including those in unread tables
	previous map[endpoint]bool
	baseline map[socketTable]bool
	known    map[string]bool
	counters map[uint64]traffic
	last     time.Time
}

func (m *monitor) update(now time.Time, rows []endpoint, counts map[uint64]traffic, trouble string, unread ...socketTable) []record {
	m.Now = now.Unix()
	if m.Started == 0 {
		m.Started = m.Now
	}
	// A failed read says nothing about which sockets closed. Remember them
	// until that table can be read again, without listing them as live.
	var missing []endpoint
	for _, e := range m.sockets {
		if slices.Contains(unread, tableOf(e)) {
			missing = append(missing, e)
		}
	}
	keepClosing(m.sockets, rows)
	m.Live = rows
	m.remember(rows, missing)
	m.sockets = slices.Concat(rows, missing)
	m.Trouble = trouble
	var delta traffic
	for id, c := range counts {
		if old, ok := m.counters[id]; ok && c.Down >= old.Down && c.Up >= old.Up {
			delta.Down += c.Down - old.Down
			delta.Up += c.Up - old.Up
		}
	}
	m.Total.Down += delta.Down
	m.Total.Up += delta.Up
	secs := now.Sub(m.last).Seconds()
	r := rate{}
	if secs > 0 && !m.last.IsZero() {
		r = rate{int64(float64(delta.Down) / secs), int64(float64(delta.Up) / secs)}
	}
	m.Graph = append(m.Graph, r)
	if len(m.Graph) > 60 {
		m.Graph = m.Graph[len(m.Graph)-60:]
	}
	m.last = now
	m.counters = counts
	if m.known == nil {
		m.known = map[string]bool{}
		m.baseline = map[socketTable]bool{}
	}
	seen := make(map[endpoint]bool, len(rows))
	var fresh []record
	for _, e := range rows {
		if e.Remote == "" || e.Scope == "Loopback" {
			continue
		}
		key := socketKey(e)
		if !m.previous[key] && !seen[key] {
			event := record{e, m.Now}
			m.Events = append(m.Events, event)
			if e.Path != "" && !m.known[strings.ToLower(e.Path)] {
				m.known[strings.ToLower(e.Path)] = true
				if m.baseline[tableOf(e)] {
					fresh = append(fresh, event)
				}
			}
		}
		seen[key] = true
	}
	for _, e := range missing {
		seen[socketKey(e)] = true
	}
	m.previous = seen
	for _, t := range socketTables {
		if !slices.Contains(unread, t) {
			m.baseline[t] = true
		}
	}
	if len(m.Events) > 1500 {
		m.Events = m.Events[len(m.Events)-1500:]
	}
	m.Alerts = append(m.Alerts, fresh...)
	if len(m.Alerts) > 200 {
		m.Alerts = m.Alerts[len(m.Alerts)-200:]
	}
	return fresh
}

func scope(a netip.Addr) string {
	a = a.Unmap()
	switch {
	case a.IsLoopback():
		return "Loopback"
	case a.IsPrivate(), a.IsLinkLocalUnicast(), netip.MustParsePrefix("100.64.0.0/10").Contains(a):
		return "Local"
	case a.IsGlobalUnicast():
		return "External"
	default:
		return "Other"
	}
}

// Decode Windows IP Helper OWNER_PID rows. Port fields use network byte order.
func decode(b []byte, v6, udp bool) ([]endpoint, error) {
	size := 24
	if udp {
		size = 12
	}
	if v6 {
		size = 56
		if udp {
			size = 28
		}
	}
	le := binary.LittleEndian.Uint32
	port := binary.BigEndian.Uint16
	if len(b) < 4 || uint64(le(b))*uint64(size) > uint64(len(b)-4) {
		return nil, errors.New("truncated IP table")
	}
	n := int(le(b))
	b = b[4:]
	rows := make([]endpoint, 0, n)
	addr := func(buf []byte) netip.Addr {
		if !v6 {
			return netip.AddrFrom4([4]byte(buf[:4]))
		}
		a := netip.AddrFrom16([16]byte(buf[:16]))
		if z := binary.BigEndian.Uint32(buf[16:]); z != 0 && a.IsLinkLocalUnicast() {
			return a.WithZone(fmt.Sprint(z))
		}
		return a
	}
	for i := 0; i < n; i++ {
		row := b[:size]
		b = b[size:]
		e := endpoint{PID: le(row[size-4:]), Proto: "TCP", Scope: "Socket"}
		if e.PID == 0 {
			continue
		}
		start, offset := 0, 4
		if v6 {
			offset = 20
		} else if !udp {
			start = 4
		}
		e.Local = addr(row[start:]).String()
		e.Port = port(row[start+offset:])
		if udp {
			e.Proto = "UDP"
			e.State = "Bound"
		} else {
			state := le(row)
			if v6 {
				state = le(row[48:])
			}
			switch state {
			case 2:
				e.State = "Listening"
			case 3:
				e.State = "Connecting"
			case 4:
				e.State = "Syn received"
			case 5:
				e.State = "Established"
			case 6, 7, 8, 9, 10:
				e.State = "Closing"
			default:
				continue
			}
			if state != 2 {
				peer := row[start+offset+4:]
				ip := addr(peer)
				e.Remote = ip.String()
				e.Scope = scope(ip)
				e.Peer = port(peer[offset:])
			}
		}
		rows = append(rows, e)
	}
	return rows, nil
}

const marker = "Portlight outbound control v1"

func ruleName(path, ip string) string {
	hash := sha256.Sum256([]byte(strings.ToLower(path) + "\n" + ip))
	return fmt.Sprintf("Portlight - %x", hash[:16])
}
func base(p string) string { return p[strings.LastIndex(p, "\\")+1:] }

type change struct {
	Action, Path, IP string
	TCP              uint16
}

func keyFor(path, ip string, tcp uint16) string {
	if tcp == 0 {
		return ruleName(path, ip)
	}
	return ruleName(path, fmt.Sprintf("tcp/%d/%s", tcp, ip))
}
func (c change) key() string { return keyFor(c.Path, c.IP, c.TCP) }
func (r rule) key() string   { return keyFor(r.Path, r.IP, r.TCP) }
func validHost(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.IsGlobalUnicast() && !a.IsLoopback() && !a.Is4In6() && a.Zone() == "" && a.String() == ip
}

func (c change) valid() error {
	p := c.Path
	if c.Action != "block" && c.Action != "remove" {
		return errors.New("unknown action")
	}
	if c.TCP != 0 {
		if !validHost(c.IP) {
			return errors.New("a TCP rule requires one specific remote IP")
		}
		if p == "" {
			return nil
		}
	}
	if len(p) < 8 || len(p) > 1024 || !strings.HasPrefix(p[1:], ":\\") || !strings.ContainsAny(p[:1], "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") || !strings.HasSuffix(strings.ToLower(p), ".exe") || strings.ContainsAny(p[3:], "\"*?|<>/:%") || strings.IndexFunc(p, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
		return errors.New("select an ordinary local .exe path")
	}
	for _, s := range strings.Split(p[3:], "\\") {
		if s == "" || strings.HasSuffix(s, ".") || strings.HasSuffix(s, " ") {
			return errors.New("ambiguous path")
		}
	}
	if c.IP != "" {
		if !validHost(c.IP) {
			return errors.New("choose a single unicast IPv4 or IPv6 address")
		}
	}
	return nil
}
