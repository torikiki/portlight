package main

import (
	"encoding/hex"
	"testing"
)

func samplePID() snapshot {
	var s snapshot
	for i, ip := range []string{"192.0.2.12", "198.51.100.10", "203.0.113.11", "203.0.113.11", "203.0.113.45", "203.0.113.56"} {
		pid, port := uint32(4720), uint16(80)
		if i == 0 {
			pid = 5190
			port = 443
		}
		s.Live = append(s.Live, endpoint{App: "PID " + number(int(pid)), PID: pid, Local: "192.168.1.25", Port: uint16(50000 + i), Remote: ip, Peer: port, State: "Established", Proto: "TCP", Scope: "External"})
	}
	return s
}
func TestUnknownOwnerControls(t *testing.T) {
	s := samplePID()
	if len(makeRows(s, 0, "")) != 2 {
		t.Fatal("group by PID")
	}
	if len(makeRows(s, 1, "PID 4720")) != 5 {
		t.Fatal("PID filter")
	}
	table := makeRows(s, 1, "")
	ids, targets := map[string]bool{}, map[string]bool{}
	for _, r := range table {
		ids[r.id] = true
		targets[r.middle] = true
		p := panel{width: 888, height: 503, tab: 1, snap: s, selected: r.id, rows: []entry{r}}
		p.draw(&preview{})
		controls := map[string]bool{}
		for _, b := range p.hits {
			controls[b.action] = true
		}
		if !controls["resolve"] || !controls["endpoint"] || !controls["disconnect"] || controls["ip"] || controls["block"] {
			t.Fatal(controls)
		}
	}
	if len(ids) != 6 || len(targets) != 5 {
		t.Fatal(ids, targets)
	}
}
func TestNarrowRules(t *testing.T) {
	ip := "192.0.2.12"
	c := change{"block", "", ip, 443}
	props := map[string]any{}
	for _, kv := range c.properties() {
		if kv.k == "RemotePorts" && props["Protocol"] != 6 {
			t.Error("wrong protocol order")
		}
		props[kv.k] = kv.v
	}
	if props["RemotePorts"] != "443" || props["RemoteAddresses"] != ip || props["ApplicationName"] != nil || props["Action"] != 0 || props["Direction"] != 2 {
		t.Fatal(props)
	}
	c2 := c
	c2.Path = "C:\\Demo.exe"
	c3 := c
	c3.TCP = 80
	if c.key() == c2.key() || c.key() == c3.key() || c2.key() == ruleName(c2.Path, ip) {
		t.Error("rule collision")
	}
	if (change{"block", c2.Path, ip, 0}).key() != ruleName(c2.Path, ip) {
		t.Error("legacy rule changed")
	}
	for _, p := range c2.properties() {
		props[p.k] = p.v
	}
	if props["ApplicationName"] != c2.Path {
		t.Error("app scope missing")
	}
	for _, bad := range []change{{"block", "", "", 443}, {"block", "", "", 0}, {"block", "", ip, 0}, {"block", "", "0.0.0.0", 80}, {"block", "", "*", 443}, {"block", "", "192.0.2.12/24", 443}, {"block", "", "127.0.0.1", 443}, {"block", "", "::1", 80}, {"block", "", "192.0.2.12,192.0.2.98", 443}} {
		if bad.valid() == nil || bad.properties() != nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	s := samplePID()
	rule1 := rule{"", ip, true, 443}
	s.Policy.Rules = []rule{rule1}
	s.Policy.Catalog = buildCatalog([]firewallRule{{Name: rule1.key(), Managed: true, Remote: ip, RemotePorts: "443", Protocol: 6, Enabled: -1, Action: 0, Direction: 2, Profiles: 7}})
	if !rule1.matchesEndpoint(s.Live[0]) || rule1.matchesEndpoint(s.Live[1]) {
		t.Fatal("match")
	}
	svc := service{}
	svc.snapshot = s
	if !svc.permitted(change{"remove", "", ip, 443}) || svc.permitted(change{"remove", "", ip, 80}) || svc.permitted(change{"remove", c2.Path, ip, 443}) {
		t.Error("incorrect scope for removal")
	}
	rows := makeRows(s, 5, ip+":443")
	if len(rows) != 1 || rows[0].app != "All apps" || rows[0].tcp != 443 {
		t.Error(rows)
	}
}
func TestTypedDestination(t *testing.T) {
	for _, s := range []string{"192.0.2.12:443", "[2001:db8::1]:80"} {
		c, ok := typedTarget(s)
		if !ok || targetText(c.IP, c.TCP) != s {
			t.Error(s)
		}
	}
	for _, s := range []string{"192.0.2.12", "192.0.2.12:0", "*:443", "192.0.2.12:65536", "example.com:443", "[::1]:80", "192.0.2.12:80,443"} {
		if _, ok := typedTarget(s); ok {
			t.Error(s)
		}
	}
}
func TestExactSocketValidation(t *testing.T) {
	s := samplePID()
	q := requestFor("disconnect", s.Live[0])
	if !q.matches(s.Live) {
		t.Fatal(q)
	}
	for _, attr := range []string{"state", "pid", "port", "local", "peer", "remote", "protocol"} {
		e := s.Live[0]
		switch attr {
		case "state":
			e.State = "Closing"
		case "pid":
			e.PID++
		case "port":
			e.Port++
		case "local":
			e.Local = "192.168.1.26"
		case "peer":
			e.Peer++
		case "remote":
			e.Remote = "192.0.2.26"
		case "protocol":
			e.Proto = "UDP"
		}
		if q.matches([]endpoint{e}) {
			t.Error(attr)
		}
	}
	row, ok := q.deleteRow()
	if !ok || hex.EncodeToString(row[:]) != "0c000000c0a80119c3500000c000020c01bb0000" {
		t.Errorf("%x", row)
	}
	q.Op = "resolve"
	if _, ok := q.deleteRow(); ok {
		t.Fatal("invalid action")
	}
	q.Op = "disconnect"
	q.Local = "2001:db8::1"
	q.Remote = "2001:db8::2"
	if _, ok := q.deleteRow(); ok {
		t.Fatal("IPv6 disconnect")
	}
}
