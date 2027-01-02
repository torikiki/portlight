package main

import (
	"encoding/binary"
	"fmt"

	"testing"
	"time"
)

func TestIPHelperRows(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		for _, udp := range []bool{false, true} {
			size := 24
			start := 4
			ipSize := 4
			address := []byte{192, 168, 0, 9}
			want := "192.168.0.9"
			if udp {
				size = 12
				start = 0
			}
			if v6 {
				size = 56
				start = 0
				ipSize = 20
				address = []byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
				want = "2001:db8::1"
				if udp {
					size = 28
				}
			}
			buf := make([]byte, 4+size)
			buf[0] = 1
			row := buf[4:]
			if !udp {
				if v6 {
					row[48] = 5
				} else {
					row[0] = 5
				}
				copy(row[start+ipSize+4:], address)
				binary.BigEndian.PutUint16(row[start+2*ipSize+4:], 443)
			}
			copy(row[start:], address)
			binary.BigEndian.PutUint16(row[start+ipSize:], 56789)
			binary.LittleEndian.PutUint32(row[size-4:], 98765)
			items, err := decode(buf, v6, udp)
			if err != nil || len(items) != 1 {
				t.Fatalf("missing row %v", err)
			}
			e := items[0]
			if e.PID != 98765 || e.Local != want || e.Port != 56789 || !udp && (e.Remote != want || e.Peer != 443) || udp && (e.Remote != "" || e.Proto != "UDP") {
				t.Errorf("%+v", e)
			}
			if _, err = decode(buf[:len(buf)-1], v6, udp); err == nil {
				t.Error("short row accepted")
			}
		}
	}
}
func TestHistoryAndRates(t *testing.T) {
	m := monitor{}
	now := time.Now()
	e := endpoint{Remote: "198.51.100.1", Path: "x", State: "Connecting"}
	sample := func(n int) []record {
		return m.update(now.Add(time.Duration(2*n)*time.Second), []endpoint{e}, map[uint64]traffic{1: {100 + uint64(200*n), 45}}, "")
	}
	if len(sample(0)) != 0 {
		t.Error("baseline generated alert")
	}
	e.State = "Established"
	sample(1)
	if len(m.Events) != 1 || m.Graph[1].Down != 100 {
		t.Fatal(m.snapshot)
	}
	e.Path = "y"
	if len(sample(2)) != 1 || len(sample(3)) != 0 {
		t.Error("first-seen detection failed")
	}
	for i := 4; i < 1700; i++ {
		e.Path = fmt.Sprint(i)
		sample(i)
	}
	if len(m.Events) != 1500 || len(m.Graph) != 60 || len(m.Alerts) != 200 {
		t.Error("history bound failed")
	}
	m.update(now.Add(2*time.Hour), nil, map[uint64]traffic{1: {2, 3}, 2: {1000000, 2000000}}, "")
	if m.Graph[59] != (rate{}) {
		t.Error("adapter reset spike")
	}
}
func TestValidation(t *testing.T) {
	c := change{"block", "C:\\Program Files\\Demo & Co\\a.exe", "", 0}
	if c.valid() != nil {
		t.Fatal("valid path rejected")
	}
	for _, ip := range []string{"1.2.3.4", "2001:db8::1", "192.168.0.2"} {
		c.IP = ip
		if c.valid() != nil {
			t.Error(ip)
		}
	}
	for _, ip := range []string{"*", "::", "127.0.0.1", "1.2.3.4/0", "::ffff:192.168.0.1", "1.2.3.4,2.2.2.2"} {
		c.IP = ip
		if c.valid() == nil {
			t.Error(ip)
		}
	}
	c.IP = ""
	for _, p := range []string{"", "x.exe", "C:\\..\\x.exe", "C:\\%temp%\\x.exe", "C:\\file.exe.txt", "C:\\bad\u202ef.exe", "\\\\server\\x.exe"} {
		c.Path = p
		if c.valid() == nil {
			t.Error(p)
		}
	}
	if ruleName("X", "") == ruleName("X", "1.2.3.4") || ruleName("X", "") != ruleName("x", "") {
		t.Error("rule identity")
	}
}
func TestActionScope(t *testing.T) {
	s := &service{}
	path := "C:\\Demo.exe"
	ip := "198.51.100.2"
	s.Live = []endpoint{{Path: path, Remote: ip}}
	if !s.permitted(change{"block", path, ip, 0}) || s.permitted(change{"block", path, "198.51.100.3", 0}) || s.permitted(change{"remove", path, ip, 0}) {
		t.Error("invalid scope")
	}
	s.Policy.Rules = []rule{{path, ip, true, 0}}
	if !s.permitted(change{"remove", path, ip, 0}) || s.permitted(change{"remove", path, "", 0}) {
		t.Error("removal scope")
	}
}

func tcpRow(path, local string, port uint16) endpoint {
	return endpoint{App: base(path), Path: path, Proto: "TCP", State: "Established", Local: local, Remote: "198.51.100.7", Scope: "External", PID: 10, Port: port, Peer: 443, Direction: outbound}
}

// Windows can lose the path, or report the next owner of the PID, once the
// process exits. That is still the same session.
func TestClosingSessionStaysOneEvent(t *testing.T) {
	m := monitor{}
	open := tcpRow("C:\\Demo\\app.exe", "192.0.2.5", 50000)
	m.update(time.Unix(10, 0), []endpoint{open}, nil, "")
	for i, path := range []string{"C:\\Demo\\app.exe", "", "C:\\Other\\next.exe", ""} {
		e := open
		e.State, e.Direction, e.Path, e.App = "Closing", 3, path, "PID 10"
		if fresh := m.update(time.Unix(int64(12+2*i), 0), []endpoint{e}, nil, ""); len(fresh) != 0 {
			t.Fatal("closing session raised an alert", fresh)
		}
		live := m.Live[0]
		if len(m.Events) != 1 || live.Path != open.Path || live.App != open.App || m.Since[socketKey(live)] != 10 {
			t.Fatalf("sample %d: %d events, %+v", i, len(m.Events), live)
		}
	}
	// An open session must use the path Windows reports for it now.
	other := open
	other.Path, other.App = "C:\\Other\\next.exe", "next.exe"
	m.update(time.Unix(30, 0), []endpoint{other}, nil, "")
	if m.Live[0].Path != other.Path || len(m.Events) != 2 {
		t.Fatal("open session kept an earlier path")
	}
}

func TestFailedReadKeepsSessions(t *testing.T) {
	tcp4 := socketTable{}
	m := monitor{}
	four := []endpoint{tcpRow("C:\\Demo\\a.exe", "192.0.2.5", 50000), tcpRow("C:\\Demo\\a.exe", "192.0.2.5", 50001)}
	six := tcpRow("C:\\Demo\\b.exe", "2001:db8::5", 50000)
	m.update(time.Unix(10, 0), []endpoint{four[0], four[1], six}, nil, "")
	for _, at := range []int64{12, 14} {
		m.update(time.Unix(at, 0), []endpoint{six}, nil, "TCP4", tcp4)
		if len(m.Live) != 1 || m.Live[0] != six {
			t.Fatal("unread sessions listed as live", m.Live)
		}
	}
	// One session closed and another opened while the table was unreadable.
	opened := tcpRow("C:\\Demo\\a.exe", "192.0.2.5", 50002)
	m.update(time.Unix(16, 0), []endpoint{four[0], opened, six}, nil, "")
	if len(m.Events) != 4 || m.Events[3].endpoint != opened {
		t.Fatal("history after a failed read", len(m.Events))
	}
	if m.Since[socketKey(four[0])] != 10 || m.Since[socketKey(six)] != 10 || m.Since[socketKey(opened)] != 16 {
		t.Fatal("first seen after a failed read", m.Since)
	}
	m.update(time.Unix(18, 0), []endpoint{four[0], four[1], opened, six}, nil, "")
	if len(m.Events) != 5 || m.Since[socketKey(four[1])] != 18 {
		t.Fatal("closed session was not forgotten")
	}
}

type sampleHost struct {
	platform
	rows   []endpoint
	unread []socketTable
	alerts []record
}

func (h *sampleHost) collect() ([]endpoint, map[uint64]traffic, string, []socketTable) {
	return h.rows, nil, "", h.unread
}
func (h *sampleHost) alert(list []record) { h.alerts = append(h.alerts, list...) }

// Apps already running at launch are not new, even if the first read fails.
func TestFailedFirstReadRaisesNoAlert(t *testing.T) {
	h := &sampleHost{rows: []endpoint{tcpRow("C:\\Demo\\six.exe", "2001:db8::5", 50000)}, unread: []socketTable{{}}}
	s := &service{sys: h}
	s.Notify = true
	s.sample()
	h.rows = append([]endpoint{tcpRow("C:\\Demo\\four.exe", "192.0.2.5", 50000)}, h.rows...)
	h.unread = nil
	s.sample()
	if len(h.alerts) != 0 || len(s.Events) != 2 {
		t.Fatal("running app reported as new", h.alerts)
	}
	h.rows = append([]endpoint{tcpRow("C:\\Demo\\new.exe", "192.0.2.5", 50001)}, h.rows...)
	s.sample()
	if len(h.alerts) != 1 || h.alerts[0].App != "new.exe" {
		t.Fatal("new app missed", h.alerts)
	}
}
