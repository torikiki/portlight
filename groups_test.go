package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConnectionsGroupedByApplicationAndEndpoint(t *testing.T) {
	a := demoSnapshot().Live[0]
	b, c, d, e, f, g, h := a, a, a, a, a, a, a
	b.Path = strings.ToUpper(a.Path)
	b.PID++
	b.Port++
	c.Path = "D:\\Elsewhere\\" + a.App
	d.Peer = 8443
	e.Remote = "198.51.100.15"
	f.Path = ""
	f.PID = 4242
	f.Port += 4
	g = f
	g.Port++
	h = f
	h.PID++
	h.Port += 2
	p := panel{tab: 1, snap: snapshot{Live: []endpoint{a, b, c, d, e, f, g, h, {Proto: "TCP", State: "Listening"}, {Proto: "UDP", State: "Bound"}}}}
	p.connections()
	if len(p.rows) != 6 || p.connectionCount != 8 {
		t.Fatal(p.rows)
	}
	multi := map[string]bool{}
	for _, v := range p.rows {
		if !v.group() {
			continue
		}
		if len(v.rows) != 2 || v.detail != "Established" {
			t.Fatal(v)
		}
		multi[v.id] = true
	}
	if len(multi) != 2 || !multi[connectionKey(a)] || !multi[connectionKey(f)] {
		t.Fatal(multi)
	}
	p.setIndividual(true)
	if len(p.rows) != 8 {
		t.Fatal(len(p.rows))
	}
	p.setIndividual(false)
	if len(p.rows) != 6 {
		t.Fatal(len(p.rows))
	}
}
func TestConnectionsSearchAndRates(t *testing.T) {
	p := panel{tab: 1, snap: groupDemo(), query: "13.107.42.12"}
	p.connections()
	if len(p.rows) != 1 || p.connectionCount != 4 || p.rows[0].detail != "Mixed" {
		t.Fatal(p.rows)
	}
	e := p.rows[0]
	if !strings.Contains(p.more(e), "3 established  ·  1 connecting") || !strings.Contains(p.more(e), "3 of 4 sampled") {
		t.Error(p.more(e))
	}
	v, n := p.snap.speed(e)
	if n != 3 || v != (rate{3*(56438/3) + 3*6330, 3*(5145/3) + 3*1133}) {
		t.Errorf("%v, %d", v, n)
	}
	p.snap.Since[socketKey(e.rows[2])] = 42
	if p.snap.first(e, 1) != time.Unix(42, 0).Format("15:04:05") {
		t.Error("wrong group time")
	}
	p.toggleGroup(e.id)
	p.connections()
	if len(p.rows) != 5 || p.connectionCount != 4 {
		t.Fatal("child rows changed totals")
	}
	p.query = "Connecting"
	p.connections()
	if len(p.rows) != 1 || len(p.rows[0].rows) != 1 || p.rows[0].group() || p.rows[0].child() {
		t.Fatal("hidden sessions leaked into search")
	}
	p.query = "PID 3816"
	p.connections()
	if p.connectionCount != 1 || p.rows[0].rows[0].PID != 3816 {
		t.Fatal(p.rows)
	}
	p.query = "192.168.1.25:50132"
	p.connections()
	if len(p.rows) != 1 || p.rows[0].rows[0].Port != 50132 {
		t.Fatal("wrong local port")
	}
	p.query = "PID 3716"
	p.connections()
	if len(p.rows) != 1 || len(groupTargets(p.rows[0]).targets) != 2 {
		t.Fatal("search must scope the group action")
	}
}
func TestDisclosureAndSelection(t *testing.T) {
	p := panel{tab: 1, snap: groupDemo(), visible: 3}
	p.connections()
	p.selected = p.rows[1].id
	key := p.selected
	p.groupKeyPress(true)
	p.connections()
	if !p.expanded[key] || p.rows[2].groupID != key || p.offset != 1 {
		t.Fatal("open group")
	}
	p.groupKeyPress(true)
	if p.selected != p.rows[2].id {
		t.Fatal("enter group")
	}
	id := p.selected
	p.setIndividual(true)
	if item, ok := p.chosen(); !ok || item.id != id || item.child() {
		t.Fatal("lost socket in individual view")
	}
	p.expanded = nil
	p.setIndividual(false)
	if item, ok := p.chosen(); !ok || !item.child() || item.id != id {
		t.Fatal("did not reveal selected socket")
	}
	// Reordered native table with an additional connection in the group.
	e := p.rows[2].rows[0]
	e.Port += 100
	p.snap.Live = append([]endpoint{e}, p.snap.Live...)
	p.connections()
	if !p.expanded[key] || p.selected != id || len(p.rows[1].rows) != 4 {
		t.Fatal("unstable refresh")
	}
	p.groupKeyPress(false)
	p.connections()
	if p.selected != key || !p.expanded[key] {
		t.Fatal("return to parent")
	}
	p.groupKeyPress(false)
	p.connections()
	if p.expanded[key] || p.selected != key || len(p.rows) != 6 {
		t.Fatal("collapse")
	}
	p.setIndividual(true)
	if p.selected != "" {
		t.Fatal("arbitrarily selected one of the children")
	}
	p.setIndividual(false)
	p.toggleGroup(key)
	p.snap.Live = nil
	p.connections()
	if len(p.expanded) > 0 || len(p.rows) > 0 {
		t.Fatal("stale entries")
	}
}
func TestSingletonCanBecomeGroup(t *testing.T) {
	p := panel{tab: 1, snap: groupDemo(), query: "Outlook.exe"}
	p.connections()
	id := p.rows[0].id
	p.selected = id
	before := p.snap.Live
	e := p.rows[0].rows[0]
	e.Port++
	p.snap.Live = append(p.snap.Live, e)
	p.connections()
	if len(p.rows) != 3 || p.rows[1].id != id || p.selected != id || !p.rows[1].child() {
		t.Fatal("selection widened")
	}
	p.snap.Live = before
	p.connections()
	if len(p.rows) != 1 || p.rows[0].id != id || p.rows[0].group() || p.rows[0].child() {
		t.Fatal("lost original individual session")
	}
}
func TestPreferenceRoundTrip(t *testing.T) {
	name := filepath.Join(t.TempDir(), "Portlight", "connections-view.txt")
	if loadIndividual(name) {
		t.Error("wrong default")
	}
	for _, individual := range []bool{true, false, true} {
		if err := saveIndividual(name, individual); err != nil || loadIndividual(name) != individual {
			t.Fatalf("round trip: %v", err)
		}
	}
	if err := os.WriteFile(name, []byte("unknown"), 0600); err != nil || loadIndividual(name) {
		t.Error("invalid file")
	}
	if loadIndividual("") || saveIndividual("", true) == nil {
		t.Error("missing config dir")
	}
}

func TestExactConnectionFilters(t *testing.T) {
	a := demoSnapshot().Live[0]
	a.PID = 123
	a.Peer = 443
	a.Port = 5012
	b := a
	b.PID = 1234
	b.Peer = 4430
	b.Port = 50123
	for _, query := range []string{"PID 123", pair(a), targetText(a.Local, a.Port)} {
		rows := makeRows(snapshot{Live: []endpoint{a, b}}, 1, query)
		if len(rows) != 1 || rows[0].rows[0] != a {
			t.Errorf("%s matched %+v", query, rows)
		}
	}
}
func TestLiveButtonIdentity(t *testing.T) {
	p := panel{width: 1280, height: 840, tab: 1, snap: groupDemo(), query: "8.8.8.8"}
	p.connections()
	p.selected = p.rows[0].id
	button := func() hit {
		p.draw(&preview{})
		for _, button := range p.hits {
			if button.action == "disconnectGroup" {
				return button
			}
		}
		t.Fatal("missing disconnect control")
		return hit{}
	}
	old := button()
	if old.id != groupTargets(p.rows[0]).stamp() {
		t.Fatal("unexpected action scope")
	}
	// Same number, group and position but a socket changed during the click.
	p.snap.Live[8].Port++
	p.connections()
	if old == button() {
		t.Fatal("press and release should not match")
	}
	p.busy = true
	p.draw(&preview{})
	for _, h := range p.hits {
		if h.action == "disconnectGroup" {
			t.Fatal("busy action")
		}
	}
}
