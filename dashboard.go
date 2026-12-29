package main

import (
	"math"
	"sort"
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
	c.round(x, y, 36, 36, 12, accent, download)
	c.round(x+8, y+7, 20, 20, 10, bg, bg)
	c.fill(x+8, y+16, 4, 13, bg)
	c.round(x+12, y+11, 12, 12, 6, accent, accent)
	c.round(x+15, y+14, 6, 6, 3, bg, bg)
	c.label(x+46, y-1, 113, 36, 18, text, true, false, "Portlight")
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
	y, step := 104, 42
	if compact {
		y, step = 75, 38
	} else {
		c.label(25, 74, 135, 22, metaSize, muted, true, false, "MONITOR")
	}
	for i, k := range navOrder {
		if i == 6 && !compact {
			y += 15
			c.fill(22, y-9, dx-44, 1, lineBG)
			c.label(25, y, 125, 23, metaSize, muted, true, false, "SECURITY")
			y += 31
		}
		a := "tab" + number(k)
		col := secondary
		if k == p.tab {
			c.round(11, y, dx-22, step-4, controlRadius, selectedBG, selectedBG)
			col = accent
			c.round(11, y+9, 3, step-22, 1, accent, accent)
		} else if p.hover == a {
			c.round(11, y, dx-22, step-4, controlRadius, raised, raised)
			col = text
		}
		if k == lockdown && p.hasLock() {
			col = danger
		}
		glyph(c, 25, y+(step-4)/2-9, k, col)
		c.label(56, y, dx-68, step-4, bodySize, col, k == p.tab, false, headings[k])
		p.hits = append(p.hits, hit{11, y, dx - 22, step - 4, a, ""})
		y += step
	}
	if p.height-y > 102 {
		c.fill(21, p.height-90, dx-42, 1, lineBG)
		t, ink := "Monitoring", accent
		if p.paused {
			t, ink = "View paused", warning
		}
		if p.hasLock() {
			t, ink = "Lockdown", danger
		}
		c.round(23, p.height-62, 8, 8, 4, ink, ink)
		c.label(39, p.height-72, dx-47, 28, bodySize, ink, true, false, t)
		c.label(23, p.height-44, dx-30, 23, metaSize, muted, false, false, "Portlight   /   2.8.1 beta")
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
	label(24, 10, 242, 32, titleSize, text, true, headings[p.tab])
	subtitle := []string{"Programs using the network", "Live TCP sessions", "First seen during this session", "Recent TCP activity", "TCP listeners and local UDP ports", "Windows Firewall policy", "Network activity across all adapters", "Network controls for this PC"}[p.tab]
	label(24, 39, w-540, 22, bodySize, muted, false, subtitle)
	alarm := "Alerts on"
	if !p.snap.Notify {
		alarm = "Alerts off"
	}
	pause := "Pause"
	if p.paused {
		pause = "Resume"
	}
	btn(w-488, 19, 88, alarm, "alerts", 0)
	btn(w-392, 19, 80, pause, "pause", 0)
	btn(w-304, 19, 60, "Help", "help", 0)
	btn(w-236, 19, 56, "Quit", "quit", 0)
	ask, act := "Start Ask mode", "ask"
	if p.asking {
		ask, act = "Ask window open", ""
	}
	if p.hasLock() || p.waiting {
		ask, act = "Lockdown", "tab7"
	}
	btn(w-172, 19, 148, ask, act, accent)
	y := 76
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
				col = accent
				c.round(x, y, width-3, 32, controlRadius, selectedBG, selectedBG)
				if k == p.tab {
					c.round(x+width/2-11, y+29, 20, 2, 1, accent, accent)
				}
			}
			c.label(x, y, width-3, 32, metaSize, col, true, true, t)
			add(x, y, width-3, 32, a, "")
			x += width
		}
		y += 42
	}
	if p.hasLock() && p.edit == nil {
		c.round(24, y, w-48, 46, controlRadius+6, dangerBanner, dangerBanner)
		label(43, y, w-270, 46, leadSize, danger, true, "LOCKDOWN    /    "+p.locked.status())
		btn(w-216, y+6, 186, "Restore connectivity", "unlock", accent)
		y += 58
	} else if (p.tab == dashboard || p.tab == 1) && p.edit == nil {
		// Keep the machine-wide actions separate from the TCP list filters.
		c.round(24, y, w-48, 46, controlRadius+6, panelBG, panelBG)
		glyph(c, 40, y+14, lockdown, danger)
		label(71, y, 153, 46, leadSize, text, true, "Network lockdown")
		label(216, y, w-608, 46, bodySize, muted, false, "All apps   ·   Internet + LAN")
		in, out := blockAllIn, blockAllOut
		if p.waiting {
			in, out = "", ""
		}
		btn(w-378, y+6, 168, "Block all incoming…", in, danger)
		btn(w-202, y+6, 172, "Block all outgoing…", out, danger)
		y += 58
	}
	return y
}

func (p *panel) activity(c painter, x, y, w, h int) {
	card(c, x, y, w, h)
	glyph(c, x+21, y+21, 10, download)
	c.label(x+52, y+13, 198, 33, sectionSize, text, true, false, "Network traffic")
	for i, name := range []string{"Download", "Upload"} {
		a := x + w - 215 + i*109
		col := []int{download, upload}[i]
		c.round(a, y+25, 9, 9, 5, col, col)
		c.label(a+16, y+14, 86, 30, metaSize, muted, false, false, name)
	}
	graph := p.snap.Graph
	peak := int64(1024)
	for _, r := range graph {
		peak = max(peak, r.Down, r.Up)
	}
	peak = (peak + 1023) / 1024 * 1024
	left, right, top, bottom := x+104, x+w-32, y+60, y+h-38
	steps := 4
	if h < 210 {
		steps = 2
	}
	for i := 0; i <= steps; i++ {
		py := bottom - i*(bottom-top)/steps
		c.fill(left, py, right-left, 1, lineBG)
		c.label(x+20, py-11, 82, 22, metaSize, muted, false, false, rateText(peak*int64(i)/int64(steps)))
	}
	for i := 0; i <= 4; i++ {
		px := left + (right-left)*i/4
		c.fill(px, top, 1, bottom-top, grid)
		t := []string{"−120s", "−90s", "−60s", "−30s", "Now"}[i]
		c.label(px-24, bottom+7, 48, 22, metaSize, muted, false, true, t)
	}
	for i, col := range []int{download, upload} {
		var pts []point
		for j, r := range graph {
			v := r.Down
			if i == 1 {
				v = r.Up
			}
			pts = append(pts, point{right - (len(graph)-1-j)*(right-left)/60, bottom - int(float64(bottom-top)*float64(v)/float64(peak))})
		}
		if len(pts) > 1 {
			c.line(pts, overlay(panelBG, col, 13), 5)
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
	ch := 88
	if small {
		ch = 72
	}
	// The four metrics share a surface. Compute edges separately so the
	// final column lines up even when the width isn't divisible by four.
	card(c, 24, y, w-48, ch)
	values := []string{rateText(last.Down), rateText(last.Up), number(len(apps)), number(counts[0])}
	for i, name := range []string{"Download", "Upload", "Active apps", "TCP sessions"} {
		x := 24 + (w-48)*i/4
		cw := 24 + (w-48)*(i+1)/4 - x
		if i > 0 {
			c.fill(x, y+16, 1, ch-32, lineBG)
		}
		col := []int{download, upload, secondary, secondary}[i]
		ink := text
		if i < 2 {
			ink = col
			if !small && len(s.Graph) > 1 {
				// Keep the activity trace above the value, away from long units.
				recent := s.Graph[max(0, len(s.Graph)-28):]
				peak := int64(1)
				points := make([]point, len(recent))
				for _, v := range recent {
					peak = max(peak, []int64{v.Down, v.Up}[i])
				}
				for j, v := range recent {
					val := []int64{v.Down, v.Up}[i]
					points[j] = point{x + cw - 84 + j*64/(len(recent)-1), y + 36 - int(16*float64(val)/float64(peak))}
				}
				c.line(points, col, 1)
			}
		} else {
			act := "tab" + number(i-2)
			if p.hover == act {
				c.round(x+8, y+8, cw-16, ch-16, cardRadius-8, raised, raised)
				col = accent
			}
			label(x+cw-28, y, 20, ch, 17, muted, false, "›")
			add(x, y, cw, ch, act, "")
		}
		glyph(c, x+20, y+ch/2-9, []int{8, 9, 0, 1}[i], col)
		label(x+52, y+ch/2-24, cw-64, 20, metaSize, muted, false, name)
		size := 20
		if cw < 228 {
			size = 17
		}
		label(x+52, y+ch/2-4, cw-64, 30, size, ink, true, values[i])
	}
	y += ch + 12
	right := min(365, max(280, (w-60)*32/100))
	left := w - 60 - right
	x := 36 + left
	plot := max(152, (h-y-52)*56/100)
	if small {
		plot = h - y - 38
	}
	p.activity(c, 24, y, left, plot)
	card(c, x, y, right, plot)
	label(x+20, y+12, right-40, 34, sectionSize, text, true, "Connection direction")
	colors := []int{0, upload, download, unknown}
	ly := y + plot - 117
	if plot >= 248 {
		cy := y + 48 + (plot-163)/2
		cx := x + right/2
		r := min(79, (plot-179)/2)
		arcLine(c, cx, cy, r, 0, 2*math.Pi, lineBG, 11)
		start := -math.Pi / 2
		for j := 1; j <= 3; j++ {
			if counts[j] == 0 {
				continue
			}
			end := start + 2*math.Pi*float64(counts[j])/float64(counts[0])
			arcLine(c, cx, cy, r, start, end-math.Min(0.035, (end-start)/3), colors[j], 11)
			start = end
		}
		c.label(cx-48, cy-16, 96, 32, 19, text, true, true, number(counts[0]))
	} else {
		ly = y + max(40, (plot-96+40)/2)
	}
	for i := 1; i <= 3; i++ {
		a := "jump" + number(i)
		if p.hover == a {
			c.round(x+12, ly, right-24, 31, 7, lineBG, lineBG)
		}
		c.round(x+23, ly+11, 9, 9, 5, colors[i], colors[i])
		label(x+43, ly, right-145, 31, bodySize, muted, false, directionNames[i])
		c.label(x+right-98, ly, 60, 31, leadSize, colors[i], true, true, number(counts[i]))
		label(x+right-30, ly, 23, 31, 16, muted, false, "›")
		add(x+12, ly, right-24, 31, a, "")
		ly += 32
	}
	if !small {
		y += plot + 12
		bh := h - y - 38
		card(c, 24, y, left, bh)
		label(44, y+12, left-160, 32, sectionSize, text, true, "Top apps by TCP sessions")
		label(left-62, y+12, 80, 32, metaSize, download, true, "All apps  ›")
		add(left-72, y+9, 104, 35, "tab0", "")
		n := min(5, (bh-59)/30)
		if len(apps) == 0 {
			label(44, y+56, left-40, 24, bodySize, muted, false, "No active apps in this sample")
		}
		for i := 0; i < min(n, len(apps)); i++ {
			e := apps[i]
			py := y + 52 + i*(bh-61)/max(n, 1)
			clr := ranking
			label(45, py, 167, 28, bodySize, text, false, e.app)
			c.round(212, py+10, left-257, 8, 4, lineBG, lineBG)
			c.round(212, py+10, max(4, (left-257)*len(e.rows)/len(apps[0].rows)), 8, 4, clr, clr)
			c.label(left-30, py, 40, 28, bodySize, text, true, true, number(len(e.rows)))
		}
		card(c, x, y, right, bh)
		glyph(c, x+20, y+19, 5, accent)
		label(x+49, y+12, right-56, 32, sectionSize, text, true, "Windows Firewall")
		status, ink := "Checking profiles…", muted
		if s.Policy.Warning != "" {
			status, ink = "Check firewall settings", warning
		} else if s.Policy.Checked > 0 {
			status, ink = "On for active profiles", live
		}
		label(x+21, y+47, right-34, 26, leadSize, ink, true, status)
		if bh > 155 {
			label(x+21, y+72, right-35, 25, bodySize, muted, false, countNoun(len(s.Policy.Catalog), "rule", "rules")+" in inventory")
		}
		btn(x+17, y+bh-52, (right-42)/2, "View rules", "tab5", 0)
		btn(x+25+(right-42)/2, y+bh-52, (right-42)/2, "Lockdown", "tab7", danger)
	}
	note := p.notice
	if note == "" {
		note = "Adapter speeds   ·   2-second samples   ·   Select a direction to open its TCP sessions"
	}
	if s.Trouble+s.Policy.Warning != "" {
		note = s.Trouble + " " + s.Policy.Warning
	}
	label(24, h-33, w-50, 26, metaSize, muted, false, note)
}

func (p *panel) lockPage(c painter, y int, btn drawButton, label drawLabel, add addHit) {
	w, h := p.width, p.height
	if p.hasLock() {
		card(c, 24, y, w-48, 141)
		label(47, y+12, w-90, 35, sectionSize, danger, true, "Network lockdown")
		label(47, y+51, w-90, 29, leadSize, text, false, p.locked.status())
		hint := "Restore connectivity above to end this block before choosing another."
		if p.locked.Problem {
			hint = "Review the dedicated rules in Windows Firewall. Duplicate or unrecognized rules cannot be removed here."
		}
		label(47, y+84, w-90, 32, bodySize, muted, false, hint)
	} else {
		compact := h-y < 475
		step := min(108, (h-y-111)/3)
		card(c, 24, y, w-48, step*3+9)
		for i, t := range []string{"Block direction", "Network scope", "Duration"} {
			py := y + step*i
			if i > 0 {
				c.fill(45, py, w-90, 1, lineBG)
			}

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
			label(46, dy, 145, 34, leadSize, text, true, t)
			for j, n := range names {
				selected := i == 0 && p.plan.Mode == j+1 || i == 1 && p.plan.LAN == (j == 1) || i == 2 && p.plan.Minutes == durations[j]
				tone := 0
				if selected {
					tone = selectedBG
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
				label(left, dy+40, w-left-50, 22, bodySize, muted, false, tip)
			}
		}
		y += step*3 + 25
		label(26, y, w-290, 34, bodySize, warning, true, "May interrupt trading, remote access, downloads and calls.")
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
		btn(w-245, y, 221, review, act, danger)
		if h-y >= 160 {
			label(26, y+63, w-58, 26, leadSize, text, true, "What gets blocked")
			label(26, y+95, w-58, 25, bodySize, muted, false, "This applies to all apps, services and users, even if you filtered the Connections list.")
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
	label(25, h-36, w-50, 30, bodySize, muted, false, note)
}
