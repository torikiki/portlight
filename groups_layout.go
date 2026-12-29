package main

import (
	"fmt"
	"strings"
)

// The two choices share a single track, with one active segment.
func (p *panel) connectionSwitch(c painter, x, y int) {
	c.round(x, y, 202, 34, controlRadius, panelBG, panelBG)
	for i, name := range []string{"Grouped", "Individual"} {
		a := []string{"grouped", "individual"}[i]
		left := x + 2 + 99*i
		color := muted
		if (i == 1) == p.individual {
			c.round(left, y+2, 99, 30, controlRadius-2, selectedBG, selectedBG)
			selectedMark(c, left, y, 99)
			color = accent
		} else if p.hover == a {
			color = text
			c.round(left, y+2, 99, 30, controlRadius-2, hoverBG, hoverBG)
		}
		c.label(left, y, 99, 34, bodySize, color, true, true, name)
		p.hits = append(p.hits, hit{left, y, 99, 34, a, ""})
	}
}
func (p *panel) connectionName(c painter, e entry, y, rh int, moreChildren bool) int {
	cy := y + rh/2
	if e.group() {
		n := number(len(e.rows))
		width := max(45, 28+len(n)*9)
		fill, ink := selectedBG, accent
		if p.expanded[e.id] || p.hover == "expand"+e.id {
			fill, ink = accent, bg
		}
		c.round(41, cy-13, width, 26, controlRadius, fill, fill)
		pts := []point{{51, cy - 4}, {55, cy}, {51, cy + 4}}
		if p.expanded[e.id] {
			pts = []point{{49, cy - 2}, {53, cy + 2}, {57, cy - 2}}
		}
		c.line(pts, ink, 2)
		c.label(60, cy-13, width-21, 26, metaSize, ink, true, true, n)
		p.hits = append(p.hits, hit{35, y, width + 10, rh - 1, "expand", e.id})
		return width + 9
	}
	if e.child() {
		color := disabled
		if p.selected == e.id {
			color = accent
		}
		if moreChildren {
			c.line([]point{{53, cy}, {53, y + rh}}, disabled, 1)
		}
		c.line([]point{{53, y}, {53, cy}, {91, cy}}, color, 1)
		c.round(89, cy-2, 4, 4, 2, color, color)
		return 60
	}
	return 0
}

func (p *panel) drawConnectionRates(c painter, e entry, x, y, width, rh int) {
	r, n := p.snap.speed(e)
	for i, val := range []int64{r.Down, r.Up} {
		t, ink, sign := "—", muted, 1
		if n > 0 {
			t = rateText(val)
			ink = download
			if i == 1 {
				ink = upload
			}
			if n < len(e.rows) {
				t += " *"
			}
		}
		if i == 1 {
			sign = -1
		}
		cy := y + rh/2 - 9 + i*18
		c.line([]point{{x + 5, cy - 5*sign}, {x + 5, cy + 5*sign}}, ink, 1)
		c.line([]point{{x + 1, cy + sign}, {x + 5, cy + 5*sign}, {x + 9, cy + sign}}, ink, 1)
		c.label(x+16, cy-10, width-19, 20, metaSize, ink, false, false, t)
	}
}
func (p *panel) connectionSubtitle(e entry) string {
	r := e.rows[0]
	name := processLabel(e.rows)
	if name == "PID "+number(int(r.PID)) {
		if svc := p.snap.Services[r.PID]; svc != "" {
			return name + "  ·  " + svc
		}
	}
	if !e.group() && !e.child() && p.snap.DNS {
		name += "  ·  Port " + number(int(r.Port))
	}
	return name
}
func (p *panel) connectionSummary(e entry) string {
	var parts []string
	if e.group() {
		parts = append(parts, countNoun(len(e.rows), "connection", "connections"), stateCounts(e.rows))
	} else {
		r := e.rows[0]
		parts = append(parts, "Local "+targetText(r.Local, r.Port))
	}
	if p.snap.Meter {
		_, n := p.snap.speed(e)
		parts = append(parts, fmt.Sprintf("Rates for %d of %d", n, len(e.rows)))
	}
	return strings.Join(parts, "    /    ")
}
