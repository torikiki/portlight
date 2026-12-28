package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Group only the individual connections that match the search. A group never
// contains a hidden, filtered-out connection. Its label is not a socket ID.
func connectionKey(e endpoint) string {
	return "group|" + appGroupKey(e) + "|" + e.Proto + "|" + pair(e) + "|" + number(e.direction())
}

func (e endpoint) direction() int {
	if e.Direction == 1 || e.Direction == 2 {
		return e.Direction
	}
	return 3
}
func (e entry) group() bool { return e.groupID != "" && len(e.rows) > 1 }
func (e entry) child() bool { return e.groupID != "" && len(e.rows) == 1 }

// Keep the original entry IDs for children and for singletons. A selection
// on an individual socket must never become a selection on a whole group.
func (p *panel) connections() {
	items := makeRows(p.snap, 1, p.query)
	p.counts = [4]int{len(items)}
	filtered := items[:0]
	for _, v := range items {
		d := v.rows[0].direction()
		p.counts[d]++
		if p.direction == 0 || d == p.direction {
			filtered = append(filtered, v)
		}
	}
	items = filtered
	p.connectionCount = len(items)
	if p.individual {
		p.rows = items
		return
	}
	type bucket struct {
		id    string
		items []entry
	}
	var buckets []bucket
	index := make(map[string]int)
	for _, item := range items {
		k := connectionKey(item.rows[0])
		i, ok := index[k]
		if !ok {
			i = len(buckets)
			index[k] = i
			buckets = append(buckets, bucket{id: k})
		}
		buckets[i].items = append(buckets[i].items, item)
	}
	sort.SliceStable(buckets, func(i, j int) bool {
		a, b := buckets[i], buckets[j]
		x, y := strings.ToLower(a.items[0].app), strings.ToLower(b.items[0].app)
		if x != y {
			return x < y
		}
		return a.id < b.id
	})
	// Preserve disclosure during refresh and filtering. Retire obsolete keys
	// after an unfiltered refresh so a long monitoring session stays bounded.
	if p.query == "" && p.direction == 0 {
		for k := range p.expanded {
			if _, ok := index[k]; !ok {
				delete(p.expanded, k)
			}
		}
	}
	out := make([]entry, 0, len(buckets))
	for _, b := range buckets {
		if len(b.items) == 1 {
			out = append(out, b.items[0])
			continue
		}
		sort.SliceStable(b.items, func(i, j int) bool {
			a, z := b.items[i].rows[0], b.items[j].rows[0]
			if a.PID != z.PID {
				return a.PID < z.PID
			}
			if a.Local != z.Local {
				return a.Local < z.Local
			}
			return a.Port < z.Port
		})
		parent := b.items[0]
		parent.id = b.id
		parent.groupID = b.id
		parent.rows = make([]endpoint, 0, len(b.items))
		for i := range b.items {
			child := &b.items[i]
			child.groupID = b.id
			parent.rows = append(parent.rows, child.rows[0])
			// A selected singleton may acquire siblings on the next sample.
			if child.id == p.selected {
				p.setOpen(b.id, true)
			}
		}
		parent.detail = groupState(parent.rows)
		out = append(out, parent)
		if p.expanded[b.id] {
			out = append(out, b.items...)
		}
	}
	p.rows = out
}

func (p *panel) setOpen(id string, open bool) {
	if !open {
		delete(p.expanded, id)
		return
	}
	if p.expanded == nil {
		p.expanded = make(map[string]bool)
	}
	p.expanded[id] = true
}
func (p *panel) toggleGroup(id string) {
	if p.tab != 1 || p.ask || p.individual {
		return
	}
	for i, e := range p.rows {
		if e.id != id || !e.group() {
			continue
		}
		p.selected = id
		open := !p.expanded[id]
		p.setOpen(id, open)
		if open && p.visible > 1 {
			// Show at least one child, including when opening the last visible row.
			p.offset = max(p.offset, i+min(len(e.rows)+1, p.visible)-p.visible)
		}
		return
	}
}
func (p *panel) groupKeyPress(right bool) {
	if p.tab != 1 || p.ask || p.individual || p.searching {
		return
	}
	e, ok := p.chosen()
	if !ok {
		return
	}
	if e.child() && !right {
		p.selected = e.groupID
		p.revealSelection()
	} else if e.group() {
		if p.expanded[e.id] != right {
			p.toggleGroup(e.id)
		} else if right {
			for _, child := range p.rows {
				if child.child() && child.groupID == e.id {
					p.selected = child.id
					p.revealSelection()
					break
				}
			}
		}
	}
}
func (p *panel) revealSelection() {
	for i, r := range p.rows {
		if r.id == p.selected {
			p.offset = max(0, min(i, max(p.offset, i-max(p.visible, 1)+1)))
			return
		}
	}
}
func (p *panel) setIndividual(v bool) {
	if p.tab != 1 || p.ask || p.individual == v {
		return
	}
	// Keep the selected socket visible. Never pick an arbitrary member
	// when switching away from a selected group.
	if e, ok := p.chosen(); ok && e.group() {
		p.selected = ""
	}
	p.individual = v
	p.offset = 0
	p.connections()
	p.revealSelection()
}
func groupState(rows []endpoint) string {
	if len(rows) == 0 {
		return ""
	}
	state := rows[0].State
	for _, e := range rows[1:] {
		if e.State != state {
			return "Mixed"
		}
	}
	return state
}
func stateCounts(rows []endpoint) string {
	counts := map[string]int{}
	for _, r := range rows {
		counts[r.State]++
	}
	var parts []string
	for _, name := range []string{"Established", "Connecting", "Syn received", "Closing"} {
		if n := counts[name]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(name)))
		}
	}
	return strings.Join(parts, "  ·  ")
}
func processLabel(rows []endpoint) string {
	pids := map[uint32]bool{}
	for _, e := range rows {
		pids[e.PID] = true
	}
	if len(pids) == 1 {
		return "PID " + number(int(rows[0].PID))
	}
	return countNoun(len(pids), "process", "processes")
}
func connectionModeFile() string {
	root, err := os.UserConfigDir()
	if err != nil || root == "" {
		return ""
	}
	return filepath.Join(root, "Portlight", "connections-view.txt")
}
func loadIndividual(path string) bool {
	if path == "" {
		return false
	}
	b, err := os.ReadFile(path)
	return err == nil && strings.TrimSpace(string(b)) == "individual"
}
func saveIndividual(path string, individual bool) error {
	if path == "" {
		return os.ErrInvalid
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	mode := "grouped"
	if individual {
		mode = "individual"
	}
	return os.WriteFile(path, []byte(mode+"\n"), 0600)
}
