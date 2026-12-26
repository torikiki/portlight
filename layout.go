package main

import (
	"fmt"
	"strings"
	"time"
)

const (
	bg         = 0x080a13
	panelBG    = 0x10131f
	lineBG     = 0x242837
	text       = 0xf5f5fb
	muted      = 0xabb0c2
	gold       = 0xffc33c
	white      = 0xf3f3ff
	pink       = 0xffa5a8
	amber      = 0xffcd6b
	selectedBG = 0x30291f
	live       = 0x71d9b4
)

type point struct{ x, y int }
type painter interface {
	round(x, y, w, h, r, top, bottom int)
	flag(x, y int, cc string)
	fill(x, y, w, h, color int)
	label(x, y, w, h, size, color int, bold, center bool, t string)
	line(points []point, color, width int)
}
type hit struct {
	x, y, w, h int
	action, id string
}
type panel struct {
	individual                           bool
	expanded                             map[string]bool
	connectionCount                      int
	filter                               filters
	edit                                 *editor
	width, height, tab, offset, visible  int
	hits                                 []hit
	hover, selected, query, notice       string
	searching, ask, paused, asking, busy bool
	rows                                 []entry
	snap                                 snapshot
	remaining                            time.Duration
	order                                int
	pending, missed                      int
}

func (p *panel) at(x, y int) hit {
	for _, b := range p.hits {
		if x >= b.x && x < b.x+b.w && y >= b.y && y < b.y+b.h {
			return b
		}
	}
	return hit{}
}
func (p *panel) chosen() (entry, bool) {
	for _, e := range p.rows {
		if e.id == p.selected {
			return e, true
		}
	}
	return entry{}, false
}
func (p *panel) draw(c painter) {
	w, h := p.width, p.height
	p.hits = p.hits[:0]
	s := p.snap
	compact := h < 650
	add := func(x, y, width, height int, act, id string) {
		p.hits = append(p.hits, hit{x, y, width, height, act, id})
	}
	label := func(x, y, width, height, size, color int, bold bool, t string) {
		c.label(x, y, width, height, size, color, bold, false, t)
	}
	pill := func(x, y, width, height, col int) { c.round(x, y, width, height, height/2, col, col) }
	btn := func(x, y, width int, title, action string, tone int) {
		if p.edit != nil {
			switch action {
			case "choose", "pause", "alerts", "ask":
				action = ""
			}
		}
		col, ink := 0x1c2030, text
		switch tone {
		case gold:
			col, ink = gold, bg
		case pink:
			col, ink = 0x33212c, pink
		case amber:
			col, ink = 0x362b1c, amber
		case white:
			col, ink = white, bg
		}
		if action == "" {
			col, ink = 0x141723, 0x80869b
		} else {
			add(x, y, width, 34, action, "")
			if p.hover == action {
				col, ink = white, bg
				if tone == white {
					col = gold
				}
			}
		}
		pill(x, y, width, 34, col)
		c.label(x+2, y, width-4, 34, 14, ink, true, true, title)
	}
	c.fill(0, 0, w+2, h+2, bg)
	c.round(24, 16, 38, 38, 14, 0xffd961, 0xffac18)
	pill(32, 23, 22, 22, bg)
	pill(36, 27, 14, 14, gold)
	pill(40, 31, 6, 6, bg)
	pill(32, 33, 4, 15, bg)
	label(75, 0, 140, 68, 28, gold, true, "Portlight")
	if p.ask {
		label(228, 0, w-500, 68, 15, amber, true, "ASK MODE     /     Current Windows account")
		btn(w-258, 18, 100, "Help", "help", 0)
		btn(w-146, 18, 122, "Stop   Esc", "quit", pink)
		c.round(24, 74, w-48, 108, 22, 0xffd259, 0xffb120)
		label(46, 83, w-270, 40, 23, bg, true, countNoun(p.pending, "app", "apps")+" waiting for a decision")
		label(46, 124, w-270, 23, 15, bg, false, "Attempts are blocked first. Select an app to allow a retry or keep it blocked.")
		label(46, 147, w-270, 23, 14, bg, true, "Session decisions expire together. Other firewall rules still apply.")
		sec := max(0, int(p.remaining.Seconds()))
		label(w-180, 92, 145, 28, 12, bg, true, "AUTO-STOP IN")
		label(w-180, 115, 145, 48, 32, bg, true, fmt.Sprintf("%02d:%02d", sec/60, sec%60))
	} else {
		status, color := "Live", live
		if p.paused {
			status, color = "Paused", amber
		}
		pill(222, 31, 8, 8, color)
		label(238, 0, 80, 69, 14, color, true, status)
		alarm := "Alerts on"
		if !s.Notify {
			alarm = "Alerts off"
		}
		btn(w-572, 18, 100, alarm, "alerts", 0)
		t := "Pause"
		if p.paused {
			t = "Resume"
		}
		btn(w-464, 18, 92, t, "pause", 0)
		btn(w-364, 18, 70, "Help", "help", 0)
		btn(w-286, 18, 70, "Quit", "quit", 0)
		ask, act := "Start Ask mode", "ask"
		if p.asking {
			ask, act = "Ask window open", ""
		}
		btn(w-202, 18, 178, ask, act, gold)
	}
	y := 196
	if !p.ask {
		if h >= 570 && p.tab != 5 {
			height := 120
			if compact {
				height = 82
			}
			cw := (w - 76) * 35 / 100
			for i := 0; i < 2; i++ {
				trafficCard(c, s, 24+i*(cw+14), 74, cw, height, i == 0)
			}
			x := 24 + (cw+14)*2
			c.round(x, 74, w-x-24, height, 20, 0x1c2030, 0x131723)
			addresses, active := map[string]bool{}, map[string]bool{}
			for _, e := range s.Live {
				if e.Remote != "" && e.Scope != "Loopback" {
					addresses[e.Remote] = true
					active[appGroupKey(e)] = true
				}
			}
			shift := (w - x - 24) / 2
			top := 86
			if compact {
				top = 78
			}
			for j, item := range []struct {
				name string
				n    int
			}{{"Active apps", len(active)}, {"Remote IPs", len(addresses)}} {
				a := x + 19 + j*shift
				label(a, top, shift-20, 21, 13, muted, true, item.name)
				label(a, top+21, shift-20, height/3, 25, white, true, number(item.n))
			}
			status, clr := "Checking firewall", muted
			if s.Policy.Warning != "" {
				status, clr = "Review firewall status", amber
			} else if s.Policy.Checked != 0 {
				status, clr = "Windows Firewall on", live
			}
			y = 74 + height
			if !compact {
				c.fill(x+19, y-40, w-x-62, 1, 0x2a2e3e)
			}
			pill(x+20, y-22, 8, 8, clr)
			label(x+36, y-35, w-x-68, 33, 13, clr, true, status)
			y += 14
		} else {
			y = 74
		}
		tx := 24
		for i, name := range tabs {
			tw := []int{74, 124, 105, 82, 87, 72}[i]
			act := "tab" + number(i)
			cc := muted
			if i == p.tab {
				cc = bg
				pill(tx, y, tw, 34, gold)
			} else if p.hover == act {
				cc = text
				pill(tx, y, tw, 34, lineBG)
			}
			c.label(tx, y, tw, 34, 15, cc, true, true, name)
			add(tx, y, tw, 34, act, "")
			tx += tw + 3
		}
		btn(w-200, y, 176, "+  Block a program", "choose", 0)
		y += 46
	}
	if p.tab == 5 && !p.ask {
		p.drawRules(c, btn, label, add, y)
		return
	}
	sw := min(355, w*35/100)
	connections := p.tab == 1 && !p.ask
	if connections {
		sw = min(sw, w-626)
	}
	pill(24, y, sw, 34, 0x191d2b)
	add(24, y, sw-35, 34, "search", "")
	q, ink := p.query, text
	if p.searching {
		q += "|"
		ink = gold
	} else if q == "" {
		q = "Search apps, networks, IPs     /"
		if p.ask {
			q = "Search blocked attempts     /"
		}
		ink = muted
	}
	label(40, y, sw-49, 34, 14, ink, false, q)
	if p.query != "" {
		btn(24+sw-35, y, 35, "×", "clear", 0)
	}
	if connections {
		p.connectionSwitch(c, w-475, y)
		label(sw+38, y, w-520-sw, 34, 13, muted, false, countNoun(p.connectionCount, "connection", "connections"))
	} else {
		label(sw+40, y, w-sw-435, 34, 13, muted, false, countNoun(len(p.rows), "result", "results"))
	}
	if !p.ask {
		dns, shade := "DNS off", 0
		if s.DNS {
			dns, shade = "DNS on", amber
		}
		btn(w-265, y, 90, dns, "dns", shade)
		rates, tone := "Enable rates", white
		if s.Meter {
			rates, tone = "Stop rates", amber
		}
		btn(w-167, y, 143, rates, "meter", tone)
		if p.tab == 0 && s.Meter {
			order := []string{"Sort · Name", "Sort · Upload ↓", "Sort · Down ↓"}[p.order]
			btn(w-409, y, 136, order, "sort", 0)
		}
	}
	y += 45
	headers := []string{"APPLICATION", "REMOTE ENDPOINT", "NETWORK", "STATE", "FIRST SEEN"}
	cols := []int{42, w * 26 / 100, w * 52 / 100, w * 75 / 100, w * 88 / 100, w - 31}
	if connections && s.Meter {
		headers = []string{"APPLICATION", "REMOTE ENDPOINT", "NETWORK", "STATE", "DOWN / UP", "FIRST SEEN"}
		cols = []int{42, w * 24 / 100, w * 45 / 100, w * 66 / 100, w * 78 / 100, w - 125, w - 31}
		if w < 1100 {
			headers = headers[:5]
			cols = []int{42, w * 26 / 100, w * 48 / 100, w * 68 / 100, w - 151, w - 31}
		}
	} else if p.ask || p.tab >= 4 {
		cols = []int{42, w * 34 / 100, w * 62 / 100, w * 83 / 100, w - 31}
		headers = []string{"APPLICATION", "LATEST ATTEMPT", "TIME   /   COUNT", "DECISION"}
		if !p.ask && p.tab == 4 {
			headers = []string{"APPLICATION", "LOCAL ENDPOINT", "SOCKET", "PROCESS"}
		}
	} else if p.tab == 0 {
		headers = []string{"APPLICATION", "SIGNATURE", "DOWNLOAD", "UPLOAD", "FIRST SEEN", "PORTLIGHT"}
		if !s.Meter {
			headers[2], headers[3] = "TCP", "REMOTE IPs"
		}
		cols = []int{42, w * 27 / 100, w * 49 / 100, w * 62 / 100, w * 75 / 100, w * 87 / 100, w - 31}
	}
	bottom := h - 137
	c.round(24, y, w-48, bottom-y-4, 18, panelBG, panelBG)
	for i, t := range headers {
		label(cols[i], y, cols[i+1]-cols[i]-5, 34, 12, muted, true, t)
	}
	y += 34
	rh := 52
	if compact {
		rh = 41
	}
	if h >= 650 && h < 795 {
		rh = 46
	}
	p.visible = max(1, (bottom-y-6)/rh)
	p.offset = max(0, min(max(0, len(p.rows)-p.visible), p.offset))
	end := min(len(p.rows), p.offset+p.visible)
	for i := p.offset; i < end; i++ {
		e := p.rows[i]
		if e.id == p.selected {
			c.round(29, y, w-58, rh-1, 12, selectedBG, selectedBG)
			pill(30, y+9, 4, rh-19, gold)
		} else if p.hover == "row"+e.id {
			c.round(29, y, w-58, rh-1, 12, 0x1a2030, 0x1a2030)
		} else if e.child() {
			c.fill(30, y, w-60, rh-1, 0x151a29)
		} else if i != p.offset {
			c.fill(42, y, w-84, 1, 0x1e2231)
		}
		indent := 0
		if connections {
			indent = p.connectionName(c, e, y, rh, e.child() && i+1 < len(p.rows) && p.rows[i+1].child() && p.rows[i+1].groupID == e.groupID)
		}
		rowStart := 24
		if e.group() {
			rowStart = 42 + indent - 6
		}
		add(rowStart, y, w-24-rowStart, rh-1, "row", e.id)
		cell := func(j, indent int, a, b string, ink int, bold bool) {
			x := cols[j] + indent
			width := cols[j+1] - x - 10
			if b == "" {
				label(x, y, width, rh, 14, ink, bold, a)
				return
			}
			label(x, y+rh/2-20, width, 21, 14, ink, bold, a)
			label(x, y+rh/2+1, width, 19, 12, muted, false, b)
		}
		sub := ""
		if len(e.rows) > 0 {
			r := e.rows[0]
			if p.tab == 0 {
				sub = e.middle + "   ·   " + e.detail
				if !s.Meter {
					ids := map[uint32]bool{}
					for _, row := range e.rows {
						ids[row.PID] = true
					}
					sub = "PID " + number(int(r.PID))
					if len(ids) > 1 {
						sub = countNoun(len(ids), "process", "processes")
					} else if svc := s.Services[r.PID]; svc != "" {
						sub += "  ·  " + svc
					}
				}
			} else if connections {
				sub = p.connectionSubtitle(e)
			} else if p.tab == 4 {
				sub = "PID " + number(int(r.PID))
				if svc := s.Services[r.PID]; svc != "" {
					sub += "  ·  " + svc
				}
			}
		}
		if indent == 0 {
			initial := "?"
			if e.app != "" {
				initial = strings.ToUpper(string([]rune(e.app)[0]))
			}
			avatar, letter := 0x23283b, white
			if e.id == p.selected {
				avatar, letter = gold, bg
			}
			x := 42
			indent = 40
			if connections && !p.individual {
				x = 48
				indent = 54
			}
			c.round(x, y+rh/2-15, 30, 30, 11, avatar, avatar)
			c.label(x, y+rh/2-15, 30, 30, 14, letter, true, true, initial)
		}
		cell(0, indent, e.app, sub, text, !e.child())
		lastInk := muted
		switch e.tail {
		case "Enabled", "Blocked", "App block", "IP block", "TCP block":
			lastInk = pink
		case "Allowed":
			lastInk = live
		case "Pending":
			lastInk = amber
		}
		if p.ask || p.tab >= 4 {
			cell(1, 0, e.middle, "", text, false)
			cell(2, 0, e.detail, "", muted, false)
			cell(3, 0, e.tail, "", lastInk, true)
		} else if p.tab == 0 {
			v := s.verify(e.path)
			color := muted
			if v.Status == "Verified" {
				color = live
			} else if v.Status == "Digest mismatch" {
				color = pink
			}
			cell(1, 0, v.Status, v.Publisher, color, false)
			down, up := "—", "—"
			if !s.Meter {
				down = number(len(e.rows))
				up, _, _ = strings.Cut(e.detail, " ")
			} else if r, n := s.speed(e); n > 0 {
				down = rateText(r.Down)
				up = rateText(r.Up)
				if n < len(e.rows) {
					down += " *"
					up += " *"
				}
			}
			cell(2, 0, down, "", white, false)
			cell(3, 0, up, "", gold, true)
			cell(4, 0, s.first(e, 0), "", muted, false)
			cell(5, 0, e.tail, "", lastInk, false)
		} else {
			net := lookup(e.ip)
			r := e.rows[0]
			host := ""
			if s.DNS {
				host = s.host(e.ip)
			}
			if e.child() || (connections && !e.group() && !s.DNS) {
				host = "Local  " + targetText(r.Local, r.Port)
			}
			cell(1, 0, e.middle, host, text, false)
			if net.ASN != "" {
				dx := 0
				if flagPixels(net.CC) != "" {
					c.flag(cols[2], y+rh/2-8, net.CC)
					dx = 28
				}
				cell(2, dx, net.short(), net.CC+"  ·  AS"+net.ASN, text, false)
			} else {
				cell(2, 0, "—", "", muted, false)
			}
			state, scope, stateInk := r.State, r.Scope, muted
			if e.group() {
				state = e.detail
				if state == "Mixed" {
					stateInk = amber
					est := 0
					for _, row := range e.rows {
						if row.State == "Established" {
							est++
						}
					}
					scope = number(est) + " established"
				}
			}
			if connections && state == "Established" {
				stateInk = live
			}
			cell(3, 0, state, scope, stateInk, false)
			if connections && s.Meter {
				p.drawConnectionRates(c, e, cols[4], y, cols[5]-cols[4], rh)
				if len(headers) == 6 {
					cell(5, 0, s.first(e, 1), "", muted, false)
				}
			} else {
				at := e.tail
				if connections {
					at = s.first(e, 1)
				}
				cell(4, 0, at, "", muted, false)
			}
		}
		y += rh
	}
	if end == 0 {
		empty := "No matching activity"
		if p.ask {
			empty = "No matching blocked attempts yet. Close this window to end filtering."
		}
		c.label(30, y, w-60, 40, 15, muted, false, true, empty)
	}
	y = bottom
	sel, ok := p.chosen()
	var plan disconnectPlan
	if ok && connections && sel.group() {
		plan = groupTargets(sel)
	}
	eligible := len(plan.targets)
	path := "Select a row to inspect it"
	summary := "First seen times are local to this session."
	if connections && !p.individual {
		summary = "Click a numbered arrow to see each connection, or select a group and press Right."
	}
	if p.tab == 0 && !s.Meter {
		summary = "Enable rates to measure per-app TCP upload and download."
	}
	if p.ask {
		summary = "Review the full application path before approving."
	}
	if ok {
		path = sel.path
		if path == "" {
			path = sel.app + "   •   Executable path unavailable"
		}
		if !p.ask {
			summary = p.details(sel)
		}
	}
	label(26, y+1, w-245, 27, 14, text, true, path)
	label(26, y+26, w-245, 24, 13, muted, false, summary)
	prev, next := "", ""
	if p.offset > 0 {
		prev = "prev"
	}
	if end < len(p.rows) {
		next = "next"
	}
	btn(w-120, y+5, 43, "‹", prev, 0)
	btn(w-69, y+5, 43, "›", next, 0)
	page := "0"
	if end > 0 {
		page = fmt.Sprintf("%d–%d", p.offset+1, end)
	}
	c.label(w-225, y+5, 100, 34, 13, muted, false, true, page)
	y += 59
	enabled := func(condition bool, id string) string {
		if ok && condition {
			return id
		}
		return ""
	}
	btn(24, y, 100, "Inspect", enabled(true, "inspect"), gold)
	if p.ask {
		btn(134, y, 165, "Allow for session", enabled(validID(sel.path) && sel.tail != "Allowed", "allow"), gold)
		btn(309, y, 158, "Keep blocked", enabled(sel.tail != "Blocked", "deny"), pink)
		label(488, y, w-520, 34, 14, muted, false, "Decisions cover the whole app, all destinations.")
	} else {
		can := !p.busy && sel.path != ""
		if !can && !p.busy && p.tab == 1 && ok && len(sel.rows) == 1 && requestFor("resolve", sel.rows[0]).valid() {
			btn(134, y, 140, "Find & block app", "resolve", pink)
		} else {
			btn(134, y, 140, "Block app", enabled(can, "block"), pink)
		}
		if p.tab == 0 {
			btn(284, y, 155, "Connections", enabled(true, "drill"), 0)
			btn(449, y, 152, "Firewall rules", enabled(sel.path != "", "appRules"), 0)
		} else if p.tab != 4 {
			if sel.path != "" || !ok {
				btn(284, y, 142, "Block IP", enabled(can && sel.ip != "" && (change{"block", sel.path, sel.ip, 0}).valid() == nil, "ip"), pink)
			}
			ep, closeAct := "", ""
			start := 436
			if ok && sel.path == "" {
				start = 284
			}
			if ok && sel.group() && !p.busy {
				if sel.path != "" && sel.tcp > 0 && (change{"block", sel.path, sel.ip, sel.tcp}).valid() == nil {
					ep = "endpoint"
				}
				if eligible > 0 && eligible <= maxGroupTargets {
					closeAct = "disconnectGroup"
				}
			} else if ok && len(sel.rows) == 1 && !p.busy {
				e := sel.rows[0]
				if e.Proto == "TCP" && e.Peer != 0 && validHost(e.Remote) {
					ep = "endpoint"
				}
				if p.tab == 1 && e.State == "Established" && requestFor("disconnect", e).valid() {
					closeAct = "disconnect"
				}
			}
			btn(start, y, 165, "Block endpoint", ep, pink)
			if p.tab == 1 {
				if sel.group() {
					title := "Disconnect group"
					if n := eligible; n > 0 {
						title = "Disconnect group (" + number(n) + ")"
					}
					btn(start+175, y, 202, title, closeAct, amber)
					// Make a mouse press invalid if the group changes before release.
					if closeAct == "disconnectGroup" {
						p.hits[len(p.hits)-1].id = plan.stamp()
					}
				} else {
					btn(start+175, y, 137, "Disconnect", closeAct, amber)
				}
			}
		}
	}
	note := p.notice
	col := muted
	if note == "" {
		if p.ask {
			note = "This window controls temporary filters. Closing it restores normal policy."
		} else {
			note = "Every 2 seconds     ·     All adapters     ·     Close to tray     ·     Press / to search"
		}
	}
	if !p.ask && p.notice == "" {
		if p.tab == 0 && s.Meter {
			note = "TCP rates     ·     * Partial coverage     ·     A dash means no sample     ·     Click Sort to change order"
		}
		if connections && s.Meter {
			note = "TCP rates     ·     * Partial coverage     ·     A dash means no sample     ·     Inspect for details"
		}
		if connections && ok && sel.group() {
			note = "Expand to disconnect one session. Firewall blocks also apply to future connections."
			if s.Meter {
				if _, n := s.speed(sel); n > 0 && n < len(sel.rows) {
					note = "* Rates include measured sessions only. Expand to see which sessions have data."
				}
			}
			if sel.path == "" {
				note = "Expand this group and select a session to check the app or block the endpoint."
			}
			if eligible > maxGroupTargets {
				note = "Too many sessions for one confirmation. Narrow your search to disconnect a smaller set."
			}
			if eligible == 0 {
				note = "Disconnect is available for established IPv4 TCP sessions only."
			}
		}
		if ok && p.tab == 1 && len(sel.rows) == 1 {
			if sel.path == "" {
				note = "Find & block app checks the owner. Block endpoint restricts this IP and TCP port only."
			}
			for _, r := range s.Policy.Rules {
				if r.matchesEndpoint(sel.rows[0]) {
					note = "TCP block saved. An existing session may still appear. Disconnect closes one current IPv4 session."
					col = amber
					break
				}
			}
		}
	}
	if p.busy {
		note = "Check the Windows permission and confirmation prompts."
	}
	if s.Trouble != "" || s.Policy.Warning != "" {
		note = strings.TrimSpace(s.Trouble + " " + s.Policy.Warning)
		col = amber
	}
	if p.missed > 0 {
		note = fmt.Sprintf("%d events could not be displayed. Stop Ask mode if an app is missing.", p.missed)
		col = amber
	}
	label(25, h-35, w-50, 29, 13, col, false, note)
}
func (p *panel) details(e entry) string {
	s := p.snap
	parts := []string{s.verify(e.path).summary()}
	if p.tab == 1 && len(e.rows) > 0 {
		parts = append([]string{p.connectionSummary(e)}, parts...)
	}
	if p.tab == 0 || p.tab == 1 || p.tab == 4 {
		if names := s.providers(e); names != "" {
			parts = append(parts, names)
		}
	}
	if p.tab == 0 {
		if s.Meter {
			_, n := s.speed(e)
			parts = append(parts, fmt.Sprintf("%d of %d TCP connections measured", n, len(e.rows)))
		} else {
			parts = append(parts, "Enable rates for TCP bandwidth")
		}
	} else if e.ip != "" {
		if o := lookup(e.ip); o.ASN != "" {
			parts = append(parts, o.full())
		}
		if s.DNS {
			parts = append(parts, s.host(e.ip))
		}
	}
	return strings.Join(parts, "    /    ")
}
func trafficCard(c painter, s snapshot, x, y, w, h int, download bool) {
	a, b, caption, ink := 0xfafaff, 0xdedff1, "Upload", 0x181929
	if download {
		a, b, caption, ink = 0xffd65a, 0xffac15, "Download", 0x1d180d
	}
	c.round(x, y+4, w, h, 22, 0x100f19, 0x070810)
	c.round(x, y, w, h, 22, a, b)
	cy := y + h/2
	dy := 1
	if !download {
		dy = -1
	}
	cx := x + 34
	c.round(cx-15, cy-15, 30, 30, 15, bg, bg)
	c.line([]point{{cx, cy - 7*dy}, {cx, cy + 7*dy}}, a, 2)
	c.line([]point{{cx - 6, cy + dy}, {cx, cy + 7*dy}, {cx + 6, cy + dy}}, a, 2)
	var peak int64 = 1024
	var v int64
	val := func(r rate) int64 {
		if download {
			return r.Down
		}
		return r.Up
	}
	for _, r := range s.Graph {
		v = val(r)
		peak = max(peak, v)
	}
	c.label(x+60, cy-30, w-74, 23, 14, ink, true, false, caption)
	size := 26
	if w < 360 {
		size = 22
	}
	if len(rateText(v)) >= 12 {
		size -= 3
	}
	c.label(x+60, cy-9, w-72, 39, size, ink, true, false, rateText(v))
	left := x + 232
	if w < 360 {
		left = x + 199
	}
	if w < 305 {
		return
	}
	right := x + w - 21
	var pts []point
	for i, r := range s.Graph {
		pts = append(pts, point{left + (60-len(s.Graph)+i)*(right-left)/59, cy + h/4 - int(float64(val(r))*float64(h/2)/float64(peak))})
	}
	c.line(pts, ink, 2)
	if len(pts) > 0 {
		pt := pts[len(pts)-1]
		c.round(pt.x-4, pt.y-4, 8, 8, 4, ink, ink)
	}
}
