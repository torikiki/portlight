package main

import (
	"fmt"
	"strings"
	"time"
)

type drawButton func(int, int, int, string, string, int)
type drawLabel func(int, int, int, int, int, int, bool, string)
type addHit func(int, int, int, int, string, string)

func (p *panel) drawRules(c painter, btn drawButton, label drawLabel, add addHit, y int) {
	w, h := p.width, p.height
	s := p.snap.Policy
	if p.edit != nil {
		p.drawEditor(c, btn, label, add, y)
		return
	}
	x := 24
	for i, t := range filterNames {
		width := []int{88, 100, 95, 107, 94, 92, 98}[i]
		act := "filter" + number(i)
		if p.filter.active(i) {
			c.round(x, y, width, 34, 17, selectedBG, selectedBG)
			c.label(x, y, width, 34, 14, accent, true, true, t)
			add(x, y, width, 34, act, "")
		} else {
			btn(x, y, width, t, act, 0)
		}
		x += width + 6
	}
	btn(w-132, y, 108, "Refresh", "refresh", 0)
	y += 45
	sw := min(442, w-484)
	c.round(24, y, sw, 34, 17, 0x142641, 0x142641)
	q, ink := p.query, text
	if p.searching {
		q += "|"
		ink = accent
	} else if q == "" {
		q = "Search rule, app, IP, port or protocol     /"
		ink = muted
	}
	if len([]rune(q)) > (sw-50)/8 && p.searching {
		q = "…" + string([]rune(q)[len([]rune(q))-(sw-50)/8:])
	}
	label(39, y, sw-53, 34, 14, ink, false, q)
	add(24, y, sw-35, 34, "search", "")
	if p.query != "" {
		btn(sw-11, y, 35, "×", "clear", 0)
	}
	total := len(s.Catalog)
	label(sw+38, y, w-sw-334, 34, 14, muted, false, fmt.Sprintf("%d of %d rules", len(p.rows), total))
	enable := func(ok bool, act string) string {
		if ok && !p.busy {
			return act
		}
		return ""
	}
	btn(w-289, y, 126, "Export policy", enable(true, "export"), white)
	btn(w-155, y, 131, "Restore policy", enable(!p.asking && !p.hasLock(), "restore"), amber)
	y += 45
	bottom := h - 137
	cols := []int{42, w * 34 / 100, w * 47 / 100, w * 61 / 100, w * 77 / 100, w * 89 / 100, w - 29}
	c.round(24, y, w-48, bottom-y-4, 17, panelBG, panelBG)
	for i, t := range []string{"RULE  /  APPLICATION", "DIRECTION", "PROTOCOL", "REMOTE IP", "ACTION", "STATUS"} {
		label(cols[i], y, cols[i+1]-cols[i]-4, 32, 12, muted, true, t)
	}
	y += 32
	rh := 51
	if h < 690 {
		rh = 43
	}
	p.visible = max(1, (bottom-y-6)/rh)
	p.offset = max(0, min(max(0, len(p.rows)-p.visible), p.offset))
	end := min(len(p.rows), p.offset+p.visible)
	for i := p.offset; i < end; i++ {
		e := p.rows[i]
		v := e.fw
		if e.id == p.selected {
			c.round(29, y, w-58, rh-1, 12, selectedBG, selectedBG)
			c.round(30, y+9, 4, rh-19, 2, accent, accent)
		} else if p.hover == "row"+e.id {
			c.round(29, y, w-58, rh-1, 12, 0x162c48, 0x162c48)
		} else if i != p.offset {
			c.fill(42, y, w-84, 1, 0x1c314e)
		}
		add(24, y, w-48, rh-1, "row", e.id)
		cell := func(j, indent int, a, b string, ink int, bold bool) {
			xx := cols[j] + indent
			cw := cols[j+1] - xx - 9
			if b == "" {
				label(xx, y, cw, rh, 14, ink, bold, a)
				return
			}
			label(xx, y+rh/2-20, cw, 21, 14, ink, bold, a)
			label(xx, y+rh/2+1, cw, 19, 12, muted, false, b)
		}
		sub := v.program()
		if v.Managed {
			sub = "Portlight"
		} else if v.caution() {
			sub = "Review   ·   " + sub
		}
		if v.sameName > 1 {
			sub = "Shared name   ·   " + sub
		}
		tone, mark := 0x22283b, ""
		if v.caution() {
			tone, mark = 0x493720, "!"
		} else if v.Managed {
			tone, mark = accent, "P"
		} else if v.Name != "" {
			mark = strings.ToUpper(string([]rune(v.heading())[0]))
		}
		fg := white
		if v.caution() {
			fg = accent
		} else if v.Managed {
			fg = bg
		}
		c.round(42, y+rh/2-14, 28, 28, 10, tone, tone)
		c.label(42, y+rh/2-14, 28, 28, 14, fg, true, true, mark)
		heading := v.heading()
		if w < 1000 && v.Managed {
			heading = v.program()
		}
		cell(0, 37, heading, sub, text, true)
		cell(1, 0, v.dir(), profiles(v.Profiles), text, false)
		cell(2, 0, protocol(v.Protocol), v.ports(), text, false)
		local := ""
		if anyValue(v.Local) != "Any" {
			local = "Local  " + v.Local
		}
		cell(3, 0, anyValue(v.Remote), local, white, false)
		ink := muted
		if v.Action == 1 {
			ink = live
		} else if v.Action == 0 {
			ink = pink
		}
		cell(4, 0, v.action(), "", ink, true)
		ink = muted
		if v.Enabled == -1 {
			ink = white
		}
		cell(5, 0, v.state(), "", ink, false)
		y += rh
	}
	if end == 0 {
		msg := "No rules match these filters."
		if s.Checked == 0 {
			msg = "Reading Windows Firewall…"
			if s.Warning != "" {
				msg = "Could not read Windows Firewall. Click Refresh to retry."
			}
		} else if total == 0 {
			msg = "Windows returned no firewall rules."
		}
		c.label(35, y+4, w-70, 39, 15, muted, false, true, msg)
	}
	y = bottom
	sel, ok := p.chosen()
	title := "Select a rule to inspect or change it"
	summary := "Amber ! marks a possible Windows, service or grouped rule. Filters can be combined."
	tone := muted
	can, toggle := false, "Enable"
	remove := false
	if ok {
		r := sel.fw
		can = s.Checked != 0 && r.canChange() && r.identical == 1
		remove = can && r.sameName == 1
		if r.Enabled == -1 {
			toggle = "Disable"
		}
		title = r.heading() + "    ·    " + r.dir() + "    ·    " + r.action()
		summary = anyValue(r.Path) + "    /    " + profiles(r.Profiles) + "    /    " + protocol(r.Protocol) + "    /    " + r.ports()
		if r.caution() {
			tone = amber
			summary = "Possible system or service rule. Review before changing.    " + summary
		}
		if lockName(r.Name) {
			tone = amber
			summary = "Use Lockdown > Restore connectivity to remove the dedicated rules."
		} else if !can {
			tone = amber
			summary = "Read only. Refresh or inspect the rule for missing details or identical copies."
		} else if r.sameName > 1 {
			tone = amber
			summary = "Shared rule name. Deletion is unavailable because Windows deletes by name."
		}
	}
	label(26, y+1, w-251, 28, 14, text, true, title)
	label(26, y+27, w-251, 24, 13, tone, false, summary)
	prev, next := "", ""
	if p.offset > 0 {
		prev = "prev"
	}
	if end < len(p.rows) {
		next = "next"
	}
	btn(w-120, y+6, 43, "‹", prev, 0)
	btn(w-69, y+6, 43, "›", next, 0)
	if end > 0 {
		c.label(w-238, y+6, 112, 34, 13, muted, false, true, fmt.Sprintf("%d–%d", p.offset+1, end))
	}
	y += 59
	btn(24, y, 105, "Inspect", enable(ok, "inspect"), accent)
	btn(138, y, 112, "Edit rule", enable(can, "edit"), 0)
	btn(259, y, 106, toggle, enable(can, "toggle"), 0)
	btn(374, y, 112, "Delete", enable(remove, "delete"), pink)
	_, manual := typedTarget(p.query)
	btn(w-211, y, 187, "Block typed IP:port", enable(manual, "manual"), pink)
	note := p.notice
	ink = muted
	if note == "" {
		note = "Search for a specific port with port:443     ·     Type IP:port to create an outbound block"
	}
	if s.Warning != "" {
		note = s.Warning
		ink = amber
	}
	if p.busy {
		note = "Waiting for Windows. Review the administrator and confirmation prompts."
	}
	if p.paused && !p.busy {
		note = "View paused. Refresh to reload Windows rules."
	}
	if s.Checked > 0 {
		label(w-188, h-35, 164, 29, 13, muted, false, "Updated  "+time.Unix(s.Checked, 0).Format("15:04:05"))
	}
	label(25, h-35, w-225, 29, 13, ink, false, note)
}
func (p *panel) drawEditor(c painter, btn drawButton, label drawLabel, add addHit, y int) {
	d, w, h := p.edit, p.width, min(p.height, 575)
	r := d.rule
	f := d.fields[d.index]
	c.round(24, y, w-48, h-y-20, 20, panelBG, panelBG)
	x := 46
	label(x, y+9, w-250, 33, 20, text, true, "Edit rule    /    "+r.heading())
	btn(w-184, y+12, 134, "Cancel    Esc", "cancelEdit", 0)
	info := r.dir() + "    ·    " + r.action() + "    ·    " + protocol(r.Protocol) + "    ·    " + r.state() + "    ·    " + profiles(r.Profiles)
	if r.Managed {
		info = "Portlight block. You can edit profiles. To change the target, remove and recreate the block."
	}
	if r.caution() {
		info = "Possible Windows or service rule. A change could disrupt system features."
	}
	label(x, y+43, w-96, 25, 14, amber, false, info)
	y += 74
	for i, field := range d.fields {
		a := 0
		if i == d.index {
			a = accent
		}
		width := (w - 92 - 4*8) / 5
		btn(x+(i%5)*(width+8), y+42*(i/5), width, field.label, "field"+number(i), a)
	}
	y += 42*((len(d.fields)+4)/5) + 6
	label(x, y, w-100, 25, 14, muted, true, "Current    "+safeString(f.value))
	y += 30
	if len(f.options) > 0 {
		width := min(168, (w-92-3*8)/4)
		for i, t := range f.options {
			a := 0
			if t == d.value {
				a = white
			}
			btn(x+(i%4)*(width+8), y+40*(i/4), width, t, "option"+number(i), a)
		}
	} else {
		c.round(x, y, w-92, 40, 12, 0x242a3b, 0x242a3b)
		v := d.value + "|"
		if d.replace {
			v = d.value
		}
		limit := (w - 130) / 9
		if len([]rune(v)) > limit {
			v = "…" + string([]rune(v)[len([]rune(v))-limit:])
		}
		label(x+12, y, w-126, 40, 15, accent, true, v)
		add(x, y, w-92, 40, "editText", "")
		label(x, y+42, w-92, 24, 13, muted, false, "Type to replace    ·    Click to append    ·    Ctrl+V to paste    ·    Backspace to erase")
	}
	note, col := f.hint, muted
	if d.problem != "" {
		note, col = d.problem, pink
	}
	label(x, max(y+76, h-113), w-92, 23, 14, col, false, note)
	label(x, h-64, w-308, 35, 13, muted, false, "One property per save. Windows will ask for confirmation.")
	btn(w-222, h-64, 176, "Review change", "saveEdit", accent)
}
