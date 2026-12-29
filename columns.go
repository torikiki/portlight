package main

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

func (p policy) appBlocked(path string) bool {
	if path == "" {
		return false
	}
	for _, r := range p.Rules {
		if r.Enabled && r.IP == "" && r.TCP == 0 && strings.EqualFold(path, r.Path) {
			return true
		}
	}
	return false
}

type columnOrder struct {
	name       string
	descending bool
}

func (p *panel) sortColumn(name string) {
	if p.ask || p.tab >= len(p.columns) {
		return
	}
	old := p.columns[p.tab]
	p.columns[p.tab] = columnOrder{name, old.name == name && !old.descending}
	if p.tab == 0 {
		p.order = 0
	}
	p.offset = 0
	p.selected = ""
}

type columnValue struct {
	label        string
	address      netip.AddrPort
	n, secondary int64
}

func (p *panel) value(e entry, name string) (k columnValue) {
	r := e.rows[0]
	switch name {
	case "APPLICATION":
		k.label = e.app
	case "REMOTE ENDPOINT", "LOCAL ENDPOINT":
		k.address, _ = netip.ParseAddrPort(e.middle)
		if !k.address.IsValid() {
			k.label = e.middle
		}
	case "NETWORK":
		k.label = lookup(e.ip).short()
	case "STATE":
		k.label = r.State
		if e.group() {
			k.label = e.detail
		}
	case "FIRST SEEN":
		k.n = e.at
		if p.tab <= 1 {
			k.n = p.snap.firstTime(e, p.tab)
		}
	case "SIGNATURE":
		v := p.snap.verify(e.path)
		k.label = v.Status + " " + v.Publisher
	case "PORTLIGHT":
		k.label = e.tail
	case "TCP":
		k.n = int64(len(e.rows))
	case "REMOTE IPs":
		count, _, _ := strings.Cut(e.detail, " ")
		k.n, _ = strconv.ParseInt(count, 10, 64)
	case "SOCKET":
		k.label = e.detail
	case "PROCESS":
		k.n = int64(r.PID)
	case "DOWNLOAD", "UPLOAD", "DOWN / UP":
		v, n := p.snap.speed(e)
		k.n = v.Down
		if name == "UPLOAD" {
			k.n = v.Up
		}
		if name == "DOWN / UP" {
			k.secondary = v.Up
		}
		if n == 0 {
			k.n = -1
		}
	}
	k.label = strings.ToLower(k.label)
	return
}

func (p *panel) orderRows() {
	if p.ask || p.tab >= len(p.columns) {
		return
	}
	o := p.columns[p.tab]
	if (p.snap.Meter && (o.name == "TCP" || o.name == "REMOTE IPs")) || (!p.snap.Meter && (o.name == "DOWNLOAD" || o.name == "UPLOAD" || o.name == "DOWN / UP")) {
		p.columns[p.tab] = columnOrder{}
		return
	}
	if o.name == "" {
		p.orderApps()
		return
	}
	// Move each expanded group as one unit. Compute expensive keys once per parent.
	type block struct {
		key  columnValue
		rows []entry
	}
	blocks := make([]block, 0, len(p.rows))
	for i := 0; i < len(p.rows); {
		j := i + 1
		for j < len(p.rows) && p.rows[j].child() {
			j++
		}
		blocks = append(blocks, block{p.value(p.rows[i], o.name), p.rows[i:j]})
		i = j
	}
	slices.SortStableFunc(blocks, func(a, b block) int {
		x, y := a.key, b.key
		if o.descending {
			x, y = y, x
		}
		return cmp.Or(strings.Compare(x.label, y.label), x.address.Compare(y.address), cmp.Compare(x.n, y.n), cmp.Compare(x.secondary, y.secondary))
	})
	out := make([]entry, 0, len(p.rows))
	for _, b := range blocks {
		out = append(out, b.rows...)
	}
	p.rows = out
}
