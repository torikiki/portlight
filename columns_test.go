package main

import (
	"strings"
	"testing"
)

func TestBlockControl(t *testing.T) {
	s := demoSnapshot()
	p := panel{width: 1280, height: 800, tab: 2, snap: s, rows: makeRows(s, 2, "")}
	p.selected = p.rows[0].id
	path := strings.ToUpper(p.rows[0].path)
	for i, r := range []rule{{path, "", true, 0}, {path, "", false, 0}, {path, "1.2.3.4", true, 0}, {path, "1.2.3.4", true, 443}, {"D:" + path[2:], "", true, 0}, {}} {
		p.snap.Policy.Rules = []rule{r}
		if i == 5 {
			p.snap.Policy.Rules = nil
		}
		c := new(preview)
		p.draw(c)
		active := false
		for _, h := range p.hits {
			if h.action == "block" {
				active = true
			}
		}
		if active != (i != 0) || strings.Contains(c.String(), "App blocked") != (i == 0) {
			t.Fatalf("incorrect block state %d", i)
		}
	}
}
func TestColumnClicks(t *testing.T) {
	a, b := demoSnapshot().Live[0], demoSnapshot().Live[28]
	a.Remote = "10.0.0.2"
	b.Remote = "10.0.0.10"
	p := panel{width: 1280, height: 800, tab: 2}
	p.snap.Alerts = []record{{a, 86399}, {b, 86401}}
	for _, name := range []string{"APPLICATION", "REMOTE ENDPOINT", "NETWORK", "STATE", "FIRST SEEN"} {
		for i := 0; i < 2; i++ {
			p.rows = makeRows(p.snap, 2, "")
			p.draw(new(preview))
			var target hit
			for _, h := range p.hits {
				if h.action == "column" && h.id == name {
					target = p.at(h.x+5, h.y+5)
				}
			}
			if target.id != name {
				t.Fatal(name)
			}
			p.sortColumn(target.id)
			p.orderRows()
			if name != "NETWORK" && name != "STATE" && (p.rows[0].ip == a.Remote) != (i == 0) {
				t.Fatal(name, i)
			}
		}
	}
}
func TestColumnGroups(t *testing.T) {
	p := panel{tab: 1, snap: demoSnapshot()}
	p.connections()
	for _, e := range p.rows {
		if e.group() {
			p.setOpen(e.id, true)
		}
	}
	p.connections()
	p.sortColumn("REMOTE ENDPOINT")
	p.orderRows()
	for i, e := range p.rows {
		if e.group() {
			for j := range e.rows {
				if p.rows[i+j+1].groupID != e.id {
					t.Fatal("split group")
				}
			}
		}
	}
}
