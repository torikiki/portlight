package main

import (
	"math"
	"sort"
)

const (
	blue   = 0x5caaff
	purple = 0xad92ff
	teal   = 0x39e6cb
	coral  = 0xff727f
	rail   = 0x0d192e
)

var headings = []string{"Apps", "Connections", "New apps", "History", "Sockets", "Firewall rules", "Dashboard", "Lockdown"}
var navOrder = []int{6, 0, 1, 2, 3, 4, 5, 7}

type shifted struct {
	painter
	dx int
}

func (s shifted) round(x, y, w, h, r, a, b int) { s.painter.round(x+s.dx, y, w, h, r, a, b) }
func (s shifted) fill(x, y, w, h, a int)        { s.painter.fill(x+s.dx, y, w, h, a) }
func (s shifted) label(x, y, w, h, size, col int, b, mid bool, t string) {
	s.painter.label(x+s.dx, y, w, h, size, col, b, mid, t)
}
func (s shifted) flag(x, y int, cc string) { s.painter.flag(x+s.dx, y, cc) }
func (s shifted) line(ps []point, col, width int) {
	pts := make([]point, len(ps))
	for i, v := range ps {
		pts[i] = point{v.x + s.dx, v.y}
	}
	s.painter.line(pts, col, width)
}

func card(c painter, x, y, w, h int) {
	c.round(x, y, w, h, 14, 0x243954, 0x182b44)
	c.round(x+1, y+1, w-2, h-2, 13, 0x112039, 0x0e1a2e)
}
func glyph(c painter, x, y, k, col int) {
	line := func(v ...int) {
		var pts []point
		for i := 0; i < len(v); i += 2 {
			pts = append(pts, point{x + v[i], y + v[i+1]})
		}
		c.line(pts, col, 2)
	}
	switch k {
	case dashboard, 0:
		for j := 0; j < 2; j++ {
			for i := 0; i < 2; i++ {
				h := 7
				if k == dashboard {
					h += 2*(1-i-j+2*i*j) - 1
				}
				a, b := x+10*i, y+10*j
				if j == 1 {
					b += 7 - h
				}
				c.round(a, b, 7, h, 2, col, col)
				if k == 0 {
					c.fill(a+2, b+2, 3, 3, rail)
				}
			}
		}
	case 1:
		line(0, 5, 16, 5, 12, 1)
		line(17, 13, 1, 13, 5, 17)
	case 2:
		line(5, 2, 5, 12)
		line(0, 7, 10, 7)
		line(13, 10, 13, 18)
		line(9, 14, 17, 14)
	case 3:
		arcLine(c, x+9, y+9, 8, -2.6, 2.4, col, 2)
		line(1, 0, 1, 6, 7, 6)
		line(9, 4, 9, 10, 13, 12)
	case 4:
		line(5, 0, 5, 6)
		line(13, 0, 13, 6)
		line(2, 6, 16, 6, 16, 10, 12, 14, 6, 14, 2, 10, 2, 6)
		line(9, 14, 9, 19)
	case 5:
		line(1, 3, 9, 0, 17, 3, 16, 11, 13, 15, 9, 18, 5, 15, 2, 11, 1, 3)
		line(5, 8, 8, 11, 13, 6)
	case 7:
		line(4, 8, 4, 5, 6, 2, 12, 2, 14, 5, 14, 8)
		c.round(x+1, y+8, 16, 11, 3, col, col)
		c.fill(x+8, y+11, 2, 5, rail)
	case 8:
		line(9, 0, 9, 16)
		line(2, 9, 9, 16, 16, 9)
	case 9:
		line(9, 18, 9, 2)
		line(2, 9, 9, 2, 16, 9)
	case 10:
		line(0, 9, 4, 9, 7, 1, 11, 17, 14, 9, 19, 9)
	}
}
func arcLine(c painter, x, y, r int, start, end float64, col, thick int) {
	n := max(2, int((end-start)*float64(r)/6))
	pts := make([]point, n+1)
	for i := range pts {
		a := start + float64(i)/float64(n)*(end-start)
		pts[i] = point{x + int(math.Round(math.Cos(a)*float64(r))), y + int(math.Round(math.Sin(a)*float64(r)))}
	}
	c.line(pts, col, thick)
}
func brand(c painter, x, y int) {
	c.round(x, y, 36, 36, 12, 0x39efd0, 0x1e9edc)
	c.round(x+8, y+7, 20, 20, 10, bg, bg)
	c.fill(x+8, y+16, 4, 13, bg)
	c.round(x+12, y+11, 12, 12, 6, teal, teal)
	c.round(x+15, y+14, 6, 6, 3, bg, bg)
	c.label(x+46, y-1, 113, 36, 22, text, true, false, "Portlight")
}
func (p *panel) draw(c painter) {
	p.hits = p.hits[:0]
	if p.ask || p.width < 1060 {
		p.content(c, false)
		return
	}
	dx := min(204, max(172, p.width/7+8))
	c.fill(0, 0, dx, p.height, rail)
	c.fill(dx-1, 0, 1, p.height, lineBG)
	brand(c, 19, 21)
	compact := p.height < 627
	y, step := 114, 46
	if compact {
		y, step = 75, 38
	} else {
		c.label(25, 82, 135, 22, 11, muted, true, false, "MONITOR")
	}
	for i, k := range navOrder {
		if i == 6 && !compact {
			y += 15
			c.fill(22, y-9, dx-44, 1, lineBG)
			c.label(25, y, 125, 23, 11, muted, true, false, "SECURITY")
			y += 31
		}
		a := "tab" + number(k)
		col := 0xb7c9e2
		if k == p.tab {
			c.round(11, y, dx-22, step-4, 9, 0x124052, 0x123545)
			col = teal
			c.round(11, y+9, 3, step-22, 1, teal, teal)
		} else if p.hover == a {
			c.round(11, y, dx-22, step-4, 9, lineBG, lineBG)
			col = text
		}
		if k == lockdown && p.hasLock() {
			col = coral
		}
		glyph(c, 25, y+(step-4)/2-9, k, col)
		c.label(56, y, dx-68, step-4, 15, col, true, false, headings[k])
		p.hits = append(p.hits, hit{11, y, dx - 22, step - 4, a, ""})
		y += step
	}
	if p.height-y > 102 {
		c.fill(21, p.height-90, dx-42, 1, lineBG)
		t, ink := "Monitoring", teal
		if p.paused {
			t, ink = "View paused", amber
		}
		if p.hasLock() {
			t, ink = "Lockdown", coral
		}
		c.round(23, p.height-62, 8, 8, 4, ink, ink)
		c.label(39, p.height-72, dx-47, 28, 14, ink, true, false, t)
		c.label(23, p.height-44, dx-30, 23, 12, muted, false, false, "Portlight   /   2.6 beta")
	}
	start := len(p.hits)
	p.width -= dx
	p.content(shifted{c, dx}, true)
	p.width += dx
	for i := start; i < len(p.hits); i++ {
		p.hits[i].x += dx
	}
}
func (p *panel) hasLock() bool { return p.locked.Mode != 0 || p.locked.Problem }
func (p *panel) header(c painter, side bool, btn drawButton, label drawLabel, add addHit) int {
	w := p.width
	label(24, 11, 242, 40, 26, text, true, headings[p.tab])
	subtitle := []string{"Programs using the network", "Live TCP sessions", "First seen during this session", "Recent TCP activity", "TCP listeners and local UDP ports", "Windows Firewall policy", "Network activity across all adapters", "Network controls for this PC"}[p.tab]
	label(25, 49, w-602, 22, 14, muted, false, subtitle)
	alarm := "Alerts on"
	if !p.snap.Notify {
		alarm = "Alerts off"
	}
	pause := "Pause"
	if p.paused {
		pause = "Resume"
	}
	btn(w-563, 23, 94, alarm, "alerts", 0)
	btn(w-461, 23, 86, pause, "pause", 0)
	btn(w-367, 23, 63, "Help", "help", 0)
	btn(w-296, 23, 62, "Quit", "quit", 0)
	ask, act := "Start Ask mode", "ask"
	if p.asking {
		ask, act = "Ask window open", ""
	}
	if p.hasLock() || p.waiting {
		ask, act = "Lockdown", "tab7"
	}
	btn(w-225, 23, 201, ask, act, accent)
	y := 86
	if !side {
		x := 24
		for _, k := range navOrder {
			width := (w - 48) / 8
			t := headings[k]
			if k == 5 {
				t = "Rules"
			}
			col := muted
			a := "tab" + number(k)
			if k == p.tab || p.hover == a {
				col = teal
				c.round(x, y, width-3, 32, 8, selectedBG, selectedBG)
			}
			c.label(x, y, width-3, 32, 13, col, true, true, t)
			add(x, y, width-3, 32, a, "")
			x += width
		}
		y += 42
	}
	if p.hasLock() && p.edit == nil {
		c.round(24, y, w-48, 46, 9, 0x572638, 0x401e32)
		label(43, y, w-270, 46, 15, 0xffa4ac, true, "LOCKDOWN    /    "+p.locked.status())
		btn(w-221, y+6, 186, "Restore connectivity", "unlock", pink)
		y += 56
	} else if (p.tab == dashboard || p.tab == 1) && p.edit == nil {
		// Keep the machine-wide actions separate from the TCP list filters.
		c.round(24, y, w-48, 46, 10, panelBG, panelBG)
		glyph(c, 40, y+14, lockdown, pink)
		label(71, y, 153, 46, 15, text, true, "Network lockdown")
		label(230, y, w-640, 46, 14, muted, false, "All apps   ·   Internet + LAN")
		in, out := blockAllIn, blockAllOut
		if p.waiting {
			in, out = "", ""
		}
		btn(w-406, y+6, 180, "Block all incoming…", in, pink)
		btn(w-218, y+6, 182, "Block all outgoing…", out, pink)
		y += 56
	}
	return y
}

func (p *panel) activity(c painter, x, y, w, h int) {
	card(c, x, y, w, h)
	glyph(c, x+21, y+21, 10, blue)
	c.label(x+52, y+13, 198, 33, 18, text, true, false, "Network traffic")
	for i, name := range []string{"Download", "Upload"} {
		a := x + w - 215 + i*109
		col := []int{blue, teal}[i]
		c.round(a, y+25, 9, 9, 5, col, col)
		c.label(a+16, y+14, 86, 30, 13, muted, false, false, name)
	}
	graph := p.snap.Graph
	peak := int64(1024)
	for _, r := range graph {
		peak = max(peak, r.Down, r.Up)
	}
	peak = (peak + 1023) / 1024 * 1024
	left, right, top, bottom := x+93, x+w-26, y+68, y+h-39
	steps := 4
	if h < 200 {
		steps = 2
	}
	for i := 0; i <= steps; i++ {
		py := bottom - i*(bottom-top)/steps
		c.fill(left, py, right-left, 1, 0x21344d)
		c.label(x+17, py-11, 75, 22, 11, muted, false, false, rateText(peak*int64(i)/int64(steps)))
	}
	for i := 0; i <= 4; i++ {
		px := left + (right-left)*i/4
		c.fill(px, top, 1, bottom-top, 0x1b2b42)
		t := []string{"−120s", "−90s", "−60s", "−30s", "Now"}[i]
		c.label(px-24, bottom+7, 48, 22, 12, muted, false, true, t)
	}
	for i, col := range []int{blue, teal} {
		var pts []point
		for j, r := range graph {
			v := r.Down
			if i == 1 {
				v = r.Up
			}
			pts = append(pts, point{right - (len(graph)-1-j)*(right-left)/60, bottom - int(float64(bottom-top)*float64(v)/float64(peak))})
		}
		if len(pts) > 1 {
			c.line(pts, []int{0x1a4169, 0x164945}[i], 6)
			c.line(pts, col, 2)
		}
		if len(pts) > 0 {
			v := pts[len(pts)-1]
			c.round(v.x-4, v.y-4, 8, 8, 4, col, col)
		}
	}
}
func (p *panel) overview(c painter, y int, btn drawButton, label drawLabel, add addHit) {
	w, h := p.width, p.height
	s := p.snap
	apps := makeRows(s, 0, "")
	sort.SliceStable(apps, func(i, j int) bool { return len(apps[i].rows) > len(apps[j].rows) })
	var counts [4]int
	for _, e := range s.Live {
		if e.Remote != "" {
			counts[0]++
			counts[e.direction()]++
		}
	}
	var last rate
	if len(s.Graph) > 0 {
		last = s.Graph[len(s.Graph)-1]
	}
	available := h - y - 39
	small := available < 475
	cw := (w - 48 - 42) / 4
	ch := 100
	if small {
		ch = 74
	}
	for i, name := range []string{"Download", "Upload", "Active apps", "TCP sessions"} {
		x := 24 + (cw+14)*i
		col := []int{blue, teal, purple, amber}[i]
		card(c, x, y, cw, ch)
		c.round(x+16, y+(ch-40)/2, 40, 40, 13, []int{0x183963, 0x104141, 0x302b56, 0x433425}[i], 0x172b45)
		glyph(c, x+27, y+ch/2-9, []int{8, 9, 0, 1}[i], col)
		label(x+69, y+ch/2-30, cw-75, 25, 14, muted, false, name)
		size := 24
		if cw < 232 {
			size = 20
		}
		label(x+69, y+ch/2-5, cw-73, 34, size, col, true, []string{rateText(last.Down), rateText(last.Up), number(len(apps)), number(counts[0])}[i])
		if !small && i < 2 && len(s.Graph) > 1 {
			start := max(0, len(s.Graph)-28)
			var spark []point
			var peak int64 = 1
			for _, v := range s.Graph[start:] {
				peak = max(peak, []int64{v.Down, v.Up}[i])
			}
			for k, v := range s.Graph[start:] {
				val := []int64{v.Down, v.Up}[i]
				spark = append(spark, point{x + 16 + k*(cw-32)/(len(s.Graph)-start-1), y + ch - 8 - int(val*10/peak)})
			}
			c.line(spark, col, 1)
		}
		if i >= 2 {
			add(x, y, cw, ch, "tab"+number(i-2), "")
		}
	}
	y += ch + 16
	right := min(365, max(280, (w-64)*32/100))
	left := w - 64 - right
	x := 40 + left
	plot := max(152, (h-y-52)*56/100)
	if small {
		plot = h - y - 38
	}
	p.activity(c, 24, y, left, plot)
	card(c, x, y, right, plot)
	label(x+20, y+12, right-40, 34, 18, text, true, "Connection direction")
	colors := []int{0, teal, blue, purple}
	ly := y + plot - 117
	if plot >= 264 {
		cy := y + 48 + (plot-163)/2
		cx := x + right/2
		r := min(79, (plot-179)/2)
		arcLine(c, cx, cy, r, 0, 2*math.Pi, lineBG, 13)
		start := -math.Pi / 2
		for j := 1; j <= 3; j++ {
			if counts[j] == 0 {
				continue
			}
			end := start + 2*math.Pi*float64(counts[j])/float64(counts[0])
			arcLine(c, cx, cy, r, start, end-math.Min(0.035, (end-start)/3), colors[j], 13)
			start = end
		}
		c.label(cx-48, cy-16, 96, 32, 23, text, true, true, number(counts[0]))
	} else {
		ly = y + 48
	}
	for i := 1; i <= 3; i++ {
		a := "jump" + number(i)
		if p.hover == a {
			c.round(x+12, ly, right-24, 31, 7, lineBG, lineBG)
		}
		c.round(x+23, ly+11, 9, 9, 5, colors[i], colors[i])
		label(x+43, ly, right-145, 31, 14, muted, false, directionNames[i])
		c.label(x+right-98, ly, 60, 31, 15, colors[i], true, true, number(counts[i]))
		label(x+right-30, ly, 23, 31, 17, muted, false, "›")
		add(x+12, ly, right-24, 31, a, "")
		ly += 32
	}
	if !small {
		y += plot + 16
		bh := h - y - 38
		card(c, 24, y, left, bh)
		label(44, y+12, left-160, 32, 18, text, true, "Top apps by TCP sessions")
		label(left-62, y+12, 80, 32, 13, blue, true, "All apps  ›")
		add(left-72, y+9, 104, 35, "tab0", "")
		n := min(5, (bh-59)/30)
		if len(apps) == 0 {
			label(44, y+56, left-40, 24, 14, muted, false, "No active apps in this sample")
		}
		for i := 0; i < min(n, len(apps)); i++ {
			e := apps[i]
			py := y + 52 + i*(bh-61)/max(n, 1)
			clr := []int{blue, teal, purple, amber, coral}[i]
			label(45, py, 167, 28, 14, text, false, e.app)
			c.round(212, py+10, left-257, 8, 4, lineBG, lineBG)
			c.round(212, py+10, max(4, (left-257)*len(e.rows)/len(apps[0].rows)), 8, 4, clr, clr)
			c.label(left-30, py, 40, 28, 14, text, true, true, number(len(e.rows)))
		}
		card(c, x, y, right, bh)
		glyph(c, x+20, y+19, 5, teal)
		label(x+49, y+12, right-56, 32, 18, text, true, "Windows Firewall")
		status, ink := "Checking profiles…", muted
		if s.Policy.Warning != "" {
			status, ink = "Check firewall settings", amber
		} else if s.Policy.Checked > 0 {
			status, ink = "On for active profiles", teal
		}
		label(x+21, y+47, right-34, 26, 15, ink, true, status)
		if bh > 155 {
			label(x+21, y+76, right-35, 25, 14, muted, false, countNoun(len(s.Policy.Catalog), "rule", "rules")+" in inventory")
		}
		btn(x+17, y+bh-52, (right-42)/2, "View rules", "tab5", 0)
		btn(x+25+(right-42)/2, y+bh-52, (right-42)/2, "Lockdown", "tab7", pink)
	}
	note := p.notice
	if note == "" {
		note = "Adapter speeds   ·   2-second samples   ·   Select a direction to open its TCP sessions"
	}
	if s.Trouble+s.Policy.Warning != "" {
		note = s.Trouble + " " + s.Policy.Warning
	}
	label(25, h-33, w-50, 26, 13, muted, false, note)
}

func (p *panel) lockPage(c painter, y int, btn drawButton, label drawLabel, add addHit) {
	w, h := p.width, p.height
	if p.hasLock() {
		card(c, 24, y, w-48, 141)
		label(47, y+12, w-90, 35, 20, pink, true, "Network lockdown")
		label(47, y+51, w-90, 29, 15, text, false, p.locked.status())
		hint := "Restore connectivity above to end this block before choosing another."
		if p.locked.Problem {
			hint = "Review the dedicated rules in Windows Firewall. Duplicate or unrecognized rules cannot be removed here."
		}
		label(47, y+84, w-90, 32, 14, muted, false, hint)
	} else {
		compact := h-y < 475
		step := min(108, (h-y-111)/3)
		card(c, 24, y, w-48, step*3+9)
		for i, t := range []string{"Block direction", "Network scope", "Duration"} {
			py := y + step*i
			if i > 0 {
				c.fill(45, py, w-90, 1, lineBG)
			}
			label(46, py+step/2-17, 145, 34, 16, text, true, t)
			left := 198
			names := [][]string{{"Incoming", "Outgoing", "Both directions"}, {"Internet only", "Internet + LAN"}, {"5 min", "15 min", "30 min", "60 min", "Until manually disabled"}}[i]
			acts := [][]string{{"flow1", "flow2", "flow3"}, {"internet", "everything"}, {"time0", "time1", "time2", "time3", "time4"}}[i]
			width := (w - left - 43) / len(names)
			if i == 2 {
				width = (w - left - 43 - 210) / 4
			}
			dy := py + step/2 - 17
			if !compact {
				dy -= 13
			}
			for j, n := range names {
				selected := i == 0 && p.plan.Mode == j+1 || i == 1 && p.plan.LAN == (j == 1) || i == 2 && p.plan.Minutes == durations[j]
				tone := 0
				if selected {
					tone = accent
				}
				size := width - 8
				if i == 2 && j == 4 {
					size = 208
				}
				a := acts[j]
				if p.waiting {
					a = ""
				}
				btn(left+j*width, dy, size, n, a, tone)
			}
			if !compact {
				tip := []string{p.plan.explanation(), "Keeps private and link-local addresses available under existing rules.", "Ends automatically when the timer expires or you quit Portlight."}[i]
				if i == 1 && p.plan.LAN {
					tip = "Includes LAN devices, printers and shares. Local loopback stays available."
				}
				if i == 2 && p.plan.Minutes == 0 {
					tip = "Persists across restarts. Restore connectivity here to remove only these rules."
				}
				label(left, dy+40, w-left-50, 22, 14, muted, false, tip)
			}
		}
		y += step*3 + 25
		label(26, y, w-290, 34, 14, amber, true, "May interrupt trading, remote access, downloads and calls.")
		act := "applyLock"
		if p.busy || p.asking || p.snap.Policy.Checked == 0 {
			act = ""
		}
		review := "Review block…"
		if p.plan.Mode == inbound {
			review = "Review incoming block…"
		}
		if p.plan.Mode == outbound {
			review = "Review outgoing block…"
		}
		btn(w-245, y, 221, review, act, pink)
		if h-y >= 151 {
			label(26, y+63, w-58, 26, 15, text, true, "What gets blocked")
			label(26, y+95, w-58, 25, 14, muted, false, "This applies to all apps, services and users, even if you filtered the Connections list.")
		}
	}
	note := p.notice
	if note == "" {
		note = "Applies to the entire PC after confirmation. Use only at the local PC."
	}
	if p.asking {
		note = "Close Ask mode first."
	}
	if p.snap.Policy.Checked == 0 && !p.hasLock() {
		note = "Checking Windows Firewall…"
		if p.snap.Policy.Warning != "" {
			note = p.snap.Policy.Warning
		}
	}
	if p.waiting {
		note = "Review the Windows administrator prompt and confirm your choice."
	}
	label(25, h-36, w-50, 30, 14, muted, false, note)
}
