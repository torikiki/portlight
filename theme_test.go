package main

import (
	"image"
	"math"
	"testing"
)

func luminance(rgb int) float64 {
	linear := func(n int) float64 {
		v := float64(n&255) / 255
		if v <= 0.04045 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*linear(rgb>>16) + 0.7152*linear(rgb>>8) + 0.0722*linear(rgb)
}

func contrastRatio(a, b int) float64 {
	x, y := luminance(a), luminance(b)
	return (max(x, y) + 0.05) / (min(x, y) + 0.05)
}

// Check the actual colors supplied to the painter, before font rasterization.
// Label centers lie inside their background fills, away from rounded corners.
type fillLayer struct {
	image.Rectangle
	top, bottom int
}
type contrastProbe struct {
	t       *testing.T
	layers  []fillLayer
	minimum float64
	count   int
}

func (c *contrastProbe) round(x, y, w, h, r, top, bottom int) {
	c.layers = append(c.layers, fillLayer{image.Rect(x, y, x+w, y+h), top, bottom})
}
func (c *contrastProbe) fill(x, y, w, h, col int) { c.round(x, y, w, h, 0, col, col) }
func (*contrastProbe) flag(int, int, string)      {}
func (*contrastProbe) line([]point, int, int)     {}
func (c *contrastProbe) label(x, y, w, h, size, ink int, bold, center bool, s string) {
	if s == "" || w <= 0 {
		return
	}
	if size < 11 {
		c.t.Errorf("small label %q at %d px", s, size)
	}
	pos := image.Pt(x+w/2, y+h/2)
	for i := len(c.layers) - 1; i >= 0; i-- {
		f := c.layers[i]
		if !pos.In(f.Rectangle) {
			continue
		}
		ratio := min(contrastRatio(ink, f.top), contrastRatio(ink, f.bottom))
		c.minimum = min(c.minimum, ratio)
		c.count++
		// Require the normal text threshold even for titles.
		if ratio < 4.5 {
			c.t.Errorf("%q at %v: #%06x on #%06x has contrast %.3f", s, pos, ink, f.top, ratio)
		}
		return
	}
	c.t.Errorf("no background behind %q at %v", s, pos)
}

func TestTextContrast(t *testing.T) {
	c := &contrastProbe{t: t, minimum: 21}
	draw := func(p *panel) {
		c.layers = c.layers[:0]
		p.draw(c)
	}
	s := illustrated()
	s.Policy = demoPolicy()
	for _, size := range [][2]int{{868, 483}, {1060, 620}, {1224, 810}, {1700, 980}} {
		for _, tab := range navOrder {
			p := panel{width: size[0], height: size[1], tab: tab, snap: s, plan: lockPlan{Mode: both, Minutes: 5}}
			if tab == 1 {
				p.snap = groupDemo()
				p.connections()
				p.setOpen(p.rows[1].id, true)
				p.connections()
			} else if tab < dashboard {
				p.rows = makeRows(s, tab, "")
			}
			draw(&p)
			if len(p.rows) > 0 {
				p.selected = p.rows[0].id
				if len(p.rows) > 1 {
					p.hover = "row" + p.rows[1].id
				}
			}
			draw(&p)
			p.searching = true
			p.query = "app"
			p.hover = "tab0"
			p.locked = lockState{lockPlan: lockPlan{Mode: both, LAN: true}}
			draw(&p)
			if tab == 5 {
				rule := p.rows[3].fw
				p.edit = &editor{rule: *rule, fields: fieldsFor(rule.firewallRule)}
				for j := range p.edit.fields {
					p.edit.selectField(j)
					draw(&p)
				}
			}
		}
		draw(&panel{width: size[0], height: size[1], ask: true, pending: 1})
	}
	t.Logf("%d labels, minimum ratio %.3f:1", c.count, c.minimum)
}

func TestControlContrast(t *testing.T) {
	for _, tone := range []int{0, accent, danger, warning, selectedBG} {
		for _, enabled := range []bool{false, true} {
			for _, hover := range []bool{false, true} {
				fill, ink := buttonColors(tone, enabled, hover)
				if r := contrastRatio(fill, ink); r < 4.5 {
					t.Errorf("control #%06x on #%06x has ratio %.3f", ink, fill, r)
				}
			}
		}
	}
	for _, pair := range [][2]int{{accent, selectedBG}, {accent, panelBG}, {accent, bg}, {download, panelBG}, {unknown, panelBG}, {ranking, lineBG}, {disabled, insetBG}} {
		if r := contrastRatio(pair[0], pair[1]); r < 3 {
			t.Errorf("graphic #%06x on #%06x has ratio %.3f", pair[0], pair[1], r)
		}
	}
}
