package main

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestNetworkRanges(t *testing.T) {
	for ip, asn := range map[string]string{"1.1.1.1": "13335", "8.8.8.8": "15169", "2606:4700:4700::1111": "13335", "2001:4860:4860::8888": "15169", "127.0.0.1": "", "fe80::1": "", "::1": "", "10.0.0.2": "", "192.0.2.1": "", "100.64.0.9": "", "224.0.0.1": "", "::ffff:127.0.0.1": "", "bad": ""} {
		if v := lookup(ip); v.ASN != asn {
			t.Errorf("%s: %+v", ip, v)
		}
	}
	for _, cc := range []string{"US", "IT", "NL", "GB", "JP", "ZA", "AU", "CA"} {
		if len(flagPixels(cc)) != 3072 {
			t.Fatal("missing", cc)
		}
	}
	if flagPixels("99") != "" {
		t.Error("wrong flag")
	}
	for stride, table := range map[int]string{8: ipv4, 20: ipv6} {
		if len(table)%stride != 0 {
			t.Fatal("truncated")
		}
		var prev string
		for i := 0; i < len(table); i += stride {
			start := table[i : i+stride-4]
			id := binary.LittleEndian.Uint32([]byte(table[i+stride-4 : i+stride]))
			if start <= prev || int(id) >= len(names()) {
				t.Fatalf("invalid range %d", i)
			}
			prev = start
		}
	}
}
func TestMeterLayout(t *testing.T) {
	e := endpoint{Proto: "TCP", State: "Established", PID: 72, Local: "192.168.1.25", Remote: "192.0.2.12", Port: 50000, Peer: 443}
	row, v6, ok := statsRow(e)
	if v6 || !ok || hex.EncodeToString(row[:20]) != "05000000c0a80119c3500000c000020c01bb0000" {
		t.Errorf("%x", row)
	}
	e.Local = "2001:db8::1"
	e.Remote = "2001:db8::2"
	row, v6, ok = statsRow(e)
	if !v6 || !ok || row[19] != 1 || row[43] != 2 || binary.BigEndian.Uint16(row[24:]) != 50000 || binary.BigEndian.Uint16(row[48:]) != 443 {
		t.Errorf("%x", row)
	}
	e.State = "Closing"
	if _, _, ok = statsRow(e); ok {
		t.Error("closing")
	}
}
func TestSnapshotRates(t *testing.T) {
	a := demoSnapshot().Live[0]
	b := a
	b.PID++
	var sampler sampler
	start := time.Unix(100, 0)
	frame := func(sec int, events map[endpoint]traffic) map[endpoint]rate {
		return sampler.rates(start.Add(time.Duration(sec)*time.Second), events)
	}
	if len(frame(0, map[endpoint]traffic{a: {20, 10}})) != 0 {
		t.Fatal("spurious first sample")
	}
	v := frame(2, map[endpoint]traffic{a: {70, 80}, b: {900, 30}})
	if len(v) != 1 || v[a] != (rate{25, 35}) {
		t.Error(v)
	}
	v = frame(5, map[endpoint]traffic{a: {0, 1}, b: {900, 30}})
	if len(v) != 1 || v[b] != (rate{}) {
		t.Error(v)
	}
	if _, ok := v[b]; !ok {
		t.Error("idle counter missing")
	}
	frame(7, nil)
	if len(frame(9, map[endpoint]traffic{a: {2000, 22}})) != 0 {
		t.Fatal("closed connection reused")
	}
}
func TestFactsInSearch(t *testing.T) {
	s := illustrated()
	s.Services[2200] = "ExampleService"
	for _, q := range []string{"exampleService", "google llc", "AS15169", "cloudflare", "dns.google", "verified", "spotify ab"} {
		if len(makeRows(s, 1, q)) == 0 {
			t.Error(q)
		}
	}
	if len(makeRows(s, 3, "ExampleService")) != 0 {
		t.Error("historical PID alias")
	}
	p := panel{snap: s, rows: makeRows(s, 0, ""), order: 1}
	p.orderApps()
	if p.rows[0].app != "OneDrive.exe" {
		t.Fatal("upload order")
	}
	p.order = 2
	p.orderApps()
	if p.rows[0].app != "msedge.exe" {
		t.Fatal("download order")
	}
	if !strings.Contains(p.more(p.rows[0]), "ExampleService") {
		t.Error("service missing")
	}
}
func TestTimes(t *testing.T) {
	var m monitor
	e := demoSnapshot().Live[0]
	m.update(time.Unix(10, 0), []endpoint{e}, nil, "")
	s := m.snapshot
	e.State = "Closing"
	m.update(time.Unix(22, 0), []endpoint{e}, nil, "")
	if m.Since[socketKey(e)] != 10 {
		t.Fatal("state transition")
	}
	m.update(time.Unix(24, 0), nil, nil, "")
	m.update(time.Unix(26, 0), []endpoint{e}, nil, "")
	if m.Since[socketKey(e)] != 26 || m.First[appGroupKey(e)] != 10 || s.Since[socketKey(e)] != 10 {
		t.Fatal("app/socket lifetime mismatch")
	}
}
func TestClosingKeepsDirection(t *testing.T) {
	for _, d := range []int{inbound, outbound} {
		m := monitor{}
		tick := int64(10)
		step := func(e endpoint) int {
			tick += 2
			m.update(time.Unix(tick, 0), []endpoint{e}, nil, "")
			return m.Live[0].direction()
		}
		open := demoSnapshot().Live[0]
		open.State, open.Direction = "Established", d
		closing := open
		closing.State, closing.Direction = "Closing", 3
		if step(closing) != 3 {
			t.Fatal("direction invented for a session first seen closing")
		}
		step(open)
		exited := closing
		exited.Path, exited.App = "", "PID"
		// The direction must survive repeated samples and process exit.
		if step(closing) != d || step(closing) != d || step(exited) != d {
			t.Fatal("closing session lost its direction")
		}
		other := closing
		other.Port++
		if step(other) != 3 {
			t.Fatal("direction leaked to another socket")
		}
		step(open)
		reused := open
		reused.Direction = 3
		if step(reused) != 3 {
			t.Fatal("open session must use its own handshake")
		}
	}
}
func TestControlsWithFeatures(t *testing.T) {
	s := illustrated()
	for _, w := range []int{868, 888, 960, 1120, 1224, 1510} {
		for _, h := range []int{483, 503, 569, 570, 649, 650, 750, 810, 1000} {
			for tab := 0; tab < 6; tab++ {
				p := panel{width: w, height: h, snap: s, tab: tab, query: "test"}
				p.rows = makeRows(s, tab, "")
				if len(p.rows) > 0 {
					p.selected = p.rows[0].id
				}
				p.draw(&preview{})
				for i, b := range p.hits {
					if b.x < 0 || b.y < 0 || b.x+b.w > w || b.y+b.h > h {
						t.Fatal("offscreen", b)
					}
					for _, a := range p.hits[i+1:] {
						if a.x < b.x+b.w && a.x+a.w > b.x && a.y < b.y+b.h && a.y+a.h > b.y {
							t.Fatalf("%dx%d tab %d overlap %+v %+v", w, h, tab, a, b)
						}
					}
				}
			}
		}
	}
}
func TestNetworkFilterKeepsTotals(t *testing.T) {
	s := illustrated()
	a := makeRows(s, 0, "dns.google")
	for _, row := range a {
		if row.app == "msedge.exe" {
			if len(row.rows) != 26 {
				t.Errorf("incomplete group %d", len(row.rows))
			}
			return
		}
	}
	t.Fatal("missing network match")
}
