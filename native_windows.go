package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func main() { start(os.Args) }
func monitorMain() {
	s := &service{sys: windowsHost{}}
	s.Notify = true
	stop := make(chan struct{})
	defer close(stop)
	go s.run(stop)
	go s.identities(stop)
	runWindow(&window{panel: panel{tab: dashboard, plan: lockPlan{Mode: both, Minutes: 5}, individual: loadIndividual(connectionModeFile())}, svc: s, finished: make(chan completion, 4)})
}

type completion struct {
	ask bool
	msg string
}
type window struct {
	runLock      *lockRun
	trayLock     string
	lockRevision uint64
	lockPending  bool
	panel
	meterEvent  uintptr
	meterDone   chan error
	canvas      surface
	handle      uintptr
	svc         *service
	guard       *gate
	requests    requests
	finished    chan completion
	tray, modal bool
	press       hit
}

func (w *window) refresh() {
	if w.guard != nil {
		w.rows = w.requests.rows(w.query)
	} else {
		if w.tab >= dashboard {
			w.rows = nil
			w.offset = 0
		} else if w.tab == 1 {
			w.connections()
		} else if w.tab == 5 {
			w.rows = inventory(w.snap, w.filter, w.query)
		} else {
			w.rows = makeRows(w.snap, w.tab, w.query)
		}
		w.orderRows()
	}
	if _, ok := w.chosen(); !ok {
		w.selected = ""
	}
	w.redraw()
}
func (w *window) tick() {
	if w.modal {
		return
	}
	if g := w.guard; g != nil {
		w.remaining = time.Until(g.deadline)
		if w.remaining <= 0 {
			post.Call(w.handle, 0x10, 0, 0)
			return
		}
		fresh := 0
		for i := len(g.events); i > 0; i-- {
			if w.requests.add(<-g.events) {
				fresh++
			}
		}
		w.pending = 0
		for _, a := range w.requests.list {
			if a.Decision == "Pending" {
				w.pending++
			}
		}
		w.missed = w.requests.lost + int(g.lost.Load())
		if fresh > 0 {
			user.NewProc("FlashWindow").Call(w.handle, 1)
			if w.tray {
				notify(w.handle, 1, "Outbound attempt blocked", fmt.Sprintf("%d application(s) awaiting your decision. Click to review.", w.pending))
			}
		}
		w.refresh()
		return
	}
	w.pollMeter()
	w.pollLock()
	w.indicateLock()
	for len(w.finished) > 0 {
		e := <-w.finished
		if e.ask {
			w.asking = false
		} else {
			w.busy = false
			w.paused = false
		}
		w.notice = e.msg
	}
	if !w.paused {
		s := w.svc
		s.Lock()
		snap := s.snapshot
		// Existing slice elements are immutable after publication. Clone the
		// headers with capped lengths to avoid accidental appends into live data.
		snap.Graph = snap.Graph[:len(snap.Graph):len(snap.Graph)]
		snap.Events = snap.Events[:len(snap.Events):len(snap.Events)]
		snap.Alerts = snap.Alerts[:len(snap.Alerts):len(snap.Alerts)]
		s.Unlock()
		if w.notice == "Refreshing Windows rules…" && snap.Policy.Revision != w.snap.Policy.Revision {
			w.notice = ""
		}
		w.snap = snap
		if len(snap.Rates) > 0 && strings.HasPrefix(w.notice, "Waiting for TCP") {
			w.notice = ""
		}
	}
	w.refresh()
}
func (w *window) dialog(t string, flags uintptr) uintptr {
	w.modal = true
	defer func() { w.modal = false }()
	rc, _, _ := message.Call(w.handle, uintptr(unsafe.Pointer(wide(t))), uintptr(unsafe.Pointer(wide("Portlight"))), flags)
	return rc
}
func (w *window) inspect(e entry) {
	if w.tab == 5 && !w.ask && e.fw != nil {
		info := e.fw.description()
		if e.fw.sameName > 1 {
			info += "\n\nShared name. Deleting by name is unavailable."
		}
		if e.fw.identical > 1 {
			info += "\nWindows returned indistinguishable entries. These are read only."
		}
		w.dialog(info, 64)
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n\n", safeString(e.app), safeString(e.path))
	if w.ask {
		fmt.Fprintf(&b, "Latest blocked attempt   %s\n%s\n\nWindows identifies programs by their device path. A decision covers all destinations for this executable during this session.", e.middle, e.tail)
	} else if w.tab == 5 {
		return
	} else {
		b.WriteString(w.more(e))
		if w.tab == 1 && len(e.rows) > 0 {
			fmt.Fprintf(&b, "\nDirection    %s    /    %s\n", directionNames[e.rows[0].direction()], e.rows[0].Scope)
		}
		for i, r := range e.rows {
			if i == 12 {
				if e.group() {
					fmt.Fprintf(&b, "… and %d more. Expand the group for the full list.", len(e.rows)-i)
				} else {
					fmt.Fprintf(&b, "… and %d more. Open Connections to view the full list.", len(e.rows)-i)
				}
				break
			}
			if e.group() {
				fmt.Fprintf(&b, "PID %d    Local %s    %s\n", r.PID, targetText(r.Local, r.Port), r.State)
			} else {
				fmt.Fprintf(&b, "PID %d    %s    %s    %s\n", r.PID, r.Proto, pair(r), r.State)
			}
		}
		if len(e.rows) == 1 {
			r := e.rows[0]
			fmt.Fprintf(&b, "\nLocal endpoint    %s    port %d", r.Local, r.Port)
			if e.path == "" && r.Remote != "" {
				fmt.Fprint(&b, "\n\nWindows did not provide the executable path. A name beside the PID is a hint only. Use Find & block app in Connections to retry with administrator permissions.")
			}
			if r.Remote != "" {
				for _, rule := range w.snap.Policy.Rules {
					if rule.matchesEndpoint(r) {
						fmt.Fprint(&b, "\nA matching TCP block is enabled in Rules.")
						break
					}
				}
			}
		}
	}
	w.dialog(b.String(), 64)
}
func (w *window) command(b hit) {
	if w.modal {
		return
	}
	w.searching = b.action == "search"
	if b.action != "" && b.action != "row" {
		w.notice = ""
	}
	defer w.refresh()
	if w.prepareBlockAll(b.action) {
		b.action = "tab7"
	}
	if !w.ask && w.lockCommand(b.action) {
		return
	}
	if w.ruleCommand(b) {
		return
	}
	switch b.action {
	case "grouped", "individual":
		if w.ask || w.tab != 1 {
			return
		}
		v := b.action == "individual"
		w.setIndividual(v)
		if err := saveIndividual(connectionModeFile(), v); err != nil {
			w.notice = "Could not save your view preference. It will last for this session."
		}
	case "expand":
		w.toggleGroup(b.id)
	case "disconnectGroup":
		w.disconnectGroup(b.id)
	case "row":
		w.selected = b.id
	case "clear":
		w.query = ""
		w.offset = 0
	case "prev":
		w.offset -= w.visible
	case "next":
		w.offset += w.visible
	case "pause":
		w.paused = !w.paused
	case "column":
		w.sortColumn(b.id)
	case "sort":
		if w.tab == 0 && !w.ask && w.snap.Meter {
			w.columns[0] = columnOrder{}
			w.order = (w.order + 1) % 3
			w.offset = 0
			w.selected = ""
		}
	case "meter":
		if !w.ask {
			w.toggleMeter()
		}
	case "dns":
		if w.ask {
			return
		}
		on := !w.snap.DNS
		if on && w.dialog("Resolve public IP addresses?\n\nWindows will send reverse DNS requests for public destinations in live activity and session history to your configured resolver. A returned name can differ from the website or service used. Operator and flag data are already available offline.\n\nEnable for this session?", 0x124) != 6 {
			return
		}
		w.svc.toggleDNS(on)
		w.snap.DNS = on
		w.snap.Hosts = nil
	case "alerts":
		w.svc.Lock()
		w.svc.Notify = !w.svc.Notify
		w.snap.Notify = w.svc.Notify
		w.svc.Unlock()
	case "refresh":
		w.notice = "Refreshing Windows rules…"
		w.paused = false
		go w.svc.refresh()
	case "help":
		if !w.ask && w.tab == lockdown {
			w.dialog("Lockdown    /    All users and applications\n\nChoose incoming, outgoing or both. Internet only preserves ordinary private LAN addresses. A proxy or VPN on the LAN may relay traffic. Internet + LAN includes local devices.\n\nA timer starts after administrator confirmation. Quit ends timed blocks, but closing to the tray keeps them running. Persistent rules survive restart. Restore connectivity removes the dedicated blocks.\n\nFor manual recovery open wf.msc and inspect both rule lists for Portlight - Network lockdown - Incoming or Outgoing. Remove only the dedicated rules. Never test over remote access.", 64)
		} else if !w.ask && w.tab == 1 {
			w.dialog("Connections    /    Portlight 2.8.2\n\nDirection uses the TCP handshake. Unknown means Windows could not confirm the initiator.\n\nGrouped combines TCP sessions with the same executable path, remote IP and port. If the path is unknown, only sessions from the same PID are combined. Search narrows the sessions included in each group. Individual shows one row per session. Portlight remembers this choice.\n\nClick the numbered arrow to expand a group. Use Left and Right to collapse and expand, and Enter to inspect. Mixed means the sessions have different TCP states. First seen is the earliest observation among current members.\n\nEnable rates measures TCP download and upload. An asterisk marks a partial sum. A dash means no sample.\n\nDisconnect group asks for confirmation before ending matching established IPv4 sessions. The app can reconnect. Block all incoming and Block all outgoing open a PC-wide review, independent of filters. Per-app and endpoint blocks create persistent outbound firewall rules. A block can affect future sessions beyond the search results.", 64)
		} else if !w.ask && w.tab == 5 {
			w.dialog("Rules    /    Windows Firewall\n\nAll rules shows the collection Windows exposes to Portlight. Search for a name, path, service, protocol, IP, or port. Use port:443 for port matches only. Press / to search, then Enter. Click filters to combine them. All rules resets filters. Esc clears the search.\n\nInspect shows rule details. An amber ! warns about possible system or service rules. Windows may restrict managed rules. Edit one field at a time. Portlight blocks keep their original targets. Shared names cannot be deleted here.\n\nExport policy saves a .wfw file with the entire local firewall policy. Restore policy can replace rules and settings. Use a trusted file only. A recovery copy will be saved alongside it.\n\nRefresh reloads the list. Apps continues to show Portlight block badges only.", 64)
		} else if w.ask {
			w.dialog("Ask mode   /   Temporary outbound control\n\nWindows blocks matching attempts first. Click a row to inspect the full Windows device path and the latest destination. Allow for session lets the program retry any destination. Keep blocked maintains the session block. Existing Windows rules still apply.\n\nOnly attempts attributed to your Windows account are covered. Local loopback, other users and services running as SYSTEM are outside this scope. Windows can omit or throttle events. If something is missing, close this window.\n\nPress Esc or close the Ask window to end all temporary decisions.", 64)
		} else {
			w.dialog("Portlight 2.8.2   /   Native beta\n\nBlock all incoming or Block all outgoing opens Lockdown for the entire PC. Review the direction, scope and duration before confirming. Use Restore connectivity to undo the block.\n\nEnable rates starts optional TCP counters. A dash means no sample. An asterisk marks partial coverage. Click a monitor column heading to sort. Click again to reverse. Click the Apps sort control to cycle through name, upload and download.\n\nSignature checks use embedded signatures and local Windows trust data. Catalog-only files may have no embedded signature. No live revocation check is performed. Network names and flags come from the bundled IPtoASN snapshot. Optional reverse DNS gives a hostname hint only.\n\nApps and History omit loopback. Connections includes both TCP directions. Sockets lists TCP listeners and local UDP ports. Short connections can be missed between samples. Totals include all active non-loopback adapters, including VPNs.\n\nNew apps shows executable paths first seen after the initial sample. Alerts are observational. Pause freezes this view only. Press / to search, then Enter. Use the arrow keys to select and Enter to inspect.\n\nBlock app covers the executable. Block IP covers one address for that app. Block endpoint restricts one address and TCP port. It can affect all applications if the path is unavailable. Check the confirmation. Disconnect ends one active IPv4 session. Disconnect group covers matching established IPv4 sessions. To undo a persistent rule, use Rules. The separate Ask window applies temporary controls for your account and can interrupt open connections.\n\nClosing the monitor sends it to the tray. Quit stops monitoring and ends Ask mode. Permanent rules remain.", 64)
		}
	case "quit":
		if w.ask || w.dialog("Quit Portlight? Timed lockdown and temporary Ask decisions will end. Persistent Windows Firewall rules stay in place.", 0x124) == 6 {
			user.NewProc("PostQuitMessage").Call(0)
		}
	case "ask":
		if w.ask || w.asking || w.hasLock() || w.waiting {
			return
		}
		if w.dialog("Ask mode can immediately disconnect apps on this Windows account. Avoid using it during live trading, remote access or important downloads.\n\nOpen the separate administrator window? You will confirm again before filtering starts.", 0x134) != 6 {
			return
		}
		exe, err := os.Executable()
		if err != nil {
			w.notice = err.Error()
			return
		}
		w.asking = true
		w.notice = "Check the separate Ask window. Filtering starts only after confirmation."
		go func() {
			err := elevate(exe, fmt.Sprintf("--ask %d", os.Getpid()))
			msg := "Ask window closed. Temporary decisions have ended."
			if err != nil {
				msg = "Ask window closed or cancelled. " + err.Error()
			}
			w.finished <- completion{true, msg}
		}()
	case "allow", "deny":
		if !w.ask {
			return
		}
		e, ok := w.chosen()
		if !ok {
			return
		}
		allow := b.action == "allow"
		if allow && w.dialog("Allow this executable to retry all destinations for the rest of the session?\n\n"+safeString(e.path)+"\n\nLatest attempt   "+e.middle+"\nOther Windows Firewall rules remain in effect.", 0x124) != 6 {
			return
		}
		if allow || e.tail == "Allowed" {
			if err := w.guard.allow(e.path, allow); err != nil {
				w.dialog(err.Error(), 16)
				return
			}
		}
		a := &w.requests.list[w.requests.index[e.path]]
		a.Decision = "Blocked"
		w.notice = "Kept blocked for this session."
		if allow {
			a.Decision = "Allowed"
			w.notice = "Approved for this session. Retry in the application."
		}
		w.selected = ""
		w.offset = 0
		w.tick()
	case "inspect":
		if e, ok := w.chosen(); ok {
			w.inspect(e)
		}
	case "appRules":
		if e, ok := w.chosen(); ok && w.tab == 0 && !w.ask && e.path != "" {
			w.tab = 5
			w.filter = filters{}
			w.query = e.app
			w.offset = 0
			w.selected = ""
			w.paused = false
			w.notice = "Showing rules matching the executable name. Inspect the path to confirm the app."
			go w.svc.refresh()
		}
	case "drill":
		if e, ok := w.chosen(); ok {
			w.query = e.path
			if w.query == "" {
				w.query = e.app
				if len(e.rows) > 0 {
					w.query = "PID " + number(int(e.rows[0].PID))
				}
			}
			w.tab = 1
			w.direction = 0
			w.offset = 0
			w.selected = ""
		}
	case "manual", "endpoint", "resolve", "disconnect":
		if w.ask || w.busy {
			return
		}
		var c change
		var req connectionRequest
		if b.action == "manual" {
			var valid bool
			c, valid = typedTarget(w.query)
			if !valid || w.tab != 5 {
				return
			}
		} else {
			sel, ok := w.chosen()
			if !ok || len(sel.rows) == 0 {
				return
			}
			if len(sel.rows) != 1 && !(b.action == "endpoint" && w.tab == 1 && sel.group() && sel.path != "") {
				return
			}
			e := sel.rows[0]
			if b.action == "endpoint" {
				c = change{"block", sel.path, e.Remote, e.Peer}
				if e.Proto != "TCP" || c.TCP == 0 || c.valid() != nil {
					return
				}
				if sel.path == "" && w.tab == 1 {
					candidate := requestFor("endpoint", e)
					if candidate.valid() {
						req = candidate
					}
				}
			} else {
				if w.tab != 1 {
					return
				}
				req = requestFor(b.action, e)
				if !req.valid() {
					return
				}
			}
		}
		if c.TCP != 0 && c.Path == "" {
			explanation := "This rule applies to ALL APPS on this PC."
			if req.Op == "endpoint" {
				explanation = "Portlight will check the current owner. If it cannot verify the path, the final prompt will offer an ALL APPS rule."
			}
			if w.dialog("Block outbound TCP to "+targetText(c.IP, c.TCP)+"?\n\n"+explanation+" Other apps can share this address. Please check the scope after the Windows prompt.", 0x134) != 6 {
				return
			}
		}
		w.busy = true
		go func() {
			var err error
			if req.Op != "" {
				err = sendConnection(req)
			} else {
				err = (windowsHost{}).apply(c)
			}
			msg := "Outbound block saved. See Rules to review or remove it."
			if req.Op == "disconnect" {
				msg = "TCP session disconnected. It can reconnect unless restricted."
			} else {
				w.svc.refresh()
			}
			if err != nil {
				msg = err.Error()
			}
			w.finished <- completion{false, msg}
		}()
	case "block", "ip", "remove", "choose":
		if w.ask || w.busy {
			return
		}
		e, ok := w.chosen()
		c := change{Action: "block", Path: e.path}
		if b.action == "choose" {
			c = change{Action: "choose"}
		} else if !ok {
			return
		}
		if b.action == "remove" {
			c.Action = "remove"
			c.TCP = e.tcp
			c.IP = e.ip
		}
		if b.action == "ip" {
			c.IP = e.ip
		}
		w.busy = true
		go func() {
			err := w.svc.action(c)
			msg := "Outbound block saved. Review it in Rules."
			if c.Action == "remove" {
				msg = "Portlight block removed. Other rules still apply."
			}
			if err != nil {
				msg = err.Error()
			}
			w.finished <- completion{false, msg}
		}()
	default:
		if strings.HasPrefix(b.action, "tab") && !w.ask {
			w.tab = int(b.action[3] - '0')
			if w.tab == 1 {
				w.direction = 0
			}
			if w.tab == lockdown {
				w.paused = false
				go w.svc.refresh()
			}
			if w.tab == 5 {
				w.filter = filters{}
				w.paused = false
				go w.svc.refresh()
			}
			w.offset = 0
			w.selected = ""
			w.query = ""
		}
	}
}
func (w *window) key(k uintptr) {
	if w.edit != nil {
		if k == 27 {
			w.command(hit{action: "cancelEdit"})
		}
		if k == 9 {
			w.edit.selectField((w.edit.index + 1) % len(w.edit.fields))
			w.redraw()
		}
		if k == 13 {
			w.command(hit{action: "saveEdit"})
		}
		return
	}
	switch k {
	case 27:
		if w.ask {
			w.command(hit{action: "quit"})
			return
		}
		w.searching = false
		w.query = ""
		w.selected = ""
		w.offset = 0
	case 13:
		if w.searching {
			w.searching = false
		} else {
			w.command(hit{action: "inspect"})
		}
	case 33:
		w.offset -= w.visible
	case 34:
		w.offset += w.visible
	case 37, 39:
		w.groupKeyPress(k == 39)
	case 38, 40:
		i := w.offset
		if w.selected != "" {
			for n, r := range w.rows {
				if r.id == w.selected {
					i = n
					if k == 38 {
						i--
					} else {
						i++
					}
					break
				}
			}
		}
		if i >= 0 && i < len(w.rows) {
			w.selected = w.rows[i].id
			if i < w.offset {
				w.offset = i
			}
			if i >= w.offset+w.visible {
				w.offset = i - w.visible + 1
			}
		}
	}
	w.refresh()
}
func (w *window) char(k uintptr) {
	if !w.ask && w.tab >= dashboard {
		return
	}
	if d := w.edit; d != nil {
		if len(d.fields[d.index].options) > 0 {
			return
		}
		switch {
		case k == 22:
			if s := w.clipboard(); s != "" {
				d.typeText(s)
			}
		case k == 1:
			d.replace = true
		case k == 8:
			if d.replace {
				d.typeText("")
			} else if q := []rune(d.value); len(q) > 0 {
				d.value = string(q[:len(q)-1])
				d.problem = ""
			}
		case k >= 32 && k < 65536:
			d.typeText(string(rune(k)))
		}
		w.redraw()
		return
	}
	if w.searching && k == 22 {
		if v := w.clipboard(); v != "" && len(w.query)+len(v) <= 1024 {
			w.query += v
			w.offset = 0
			w.refresh()
		}
		return
	}
	if !w.searching {
		if k == '/' {
			w.searching = true
			w.redraw()
		}
		return
	}
	q := []rune(w.query)
	if k == 8 && len(q) > 0 {
		q = q[:len(q)-1]
	} else if k >= 32 && k < 65536 && len(q) < 140 {
		q = append(q, rune(k))
	} else {
		return
	}
	w.query = string(q)
	w.offset = 0
	w.refresh()
}
func runWindow(w *window) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w.ask = w.guard != nil
	name, title := "PortlightDesktop2", "Portlight 2.8.2   •   Network activity"
	if w.ask {
		name, title = "PortlightAsk2", "Portlight   •   Ask mode   |   Temporary outbound filtering"
	}
	w.canvas.fonts = map[int]uintptr{}
	defer w.canvas.done()
	defer w.canvas.begin()()
	scale, work := bootScale()
	w.canvas.scale = scale
	recreate, _, _ := user.NewProc("RegisterWindowMessageW").Call(uintptr(unsafe.Pointer(wide("TaskbarCreated"))))
	def := user.NewProc("DefWindowProcW")
	proc := syscall.NewCallback(func(h uintptr, event uint32, a, b uintptr) uintptr {
		if event == 0x24 { // WM_GETMINMAXINFO
			mm := *(**[10]int32)(unsafe.Pointer(&b))
			mm[6] = int32(w.canvas.px(900))
			mm[7] = int32(w.canvas.px(547))
			return 0
		}
		if w.handle != 0 {
			x, y := w.canvas.dp(int(int16(b))), w.canvas.dp(int(int16(b>>16)))
			switch event {
			case 0x8010:
				if b == 0x202 || b == 0x405 {
					showWindow(h)
				} else if b == 0x205 {
					if w.ask {
						w.command(hit{action: "quit"})
					} else {
						w.trayMenu()
					}
				}
				return 0
			case 0x10:
				if w.ask || !w.tray {
					user.NewProc("PostQuitMessage").Call(0)
				} else {
					user.NewProc("ShowWindow").Call(h, 0)
				}
				return 0
			case 0xf:
				w.paint()
				return 0
			case 0x14:
				return 1
			case 0x113:
				w.tick()
				return 0
			case 0x200:
				target := w.at(x, y)
				cursor(target.action != "")
				hover := target.action + target.id
				if target.action == "disconnectGroup" {
					hover = target.action
				}
				if hover != w.hover {
					w.hover = hover
					w.redraw()
				}
				return 0
			case 0x201:
				w.press = w.at(x, y)
				return 0
			case 0x202:
				target := w.at(x, y)
				if target == w.press {
					w.press = hit{}
					w.command(target)
				}
				return 0
			case 0x20a:
				if w.edit != nil {
					return 0
				}
				w.offset -= int(int16(a>>16)) / 40
				w.redraw()
				return 0
			case 0x100:
				w.key(a)
				return 0
			case 0x102:
				w.char(a)
				return 0
			}
			if recreate != 0 && uintptr(event) == recreate {
				w.tray = notify(h, 0, "", "")
				w.trayLock = ""
				if !w.tray {
					showWindow(h)
				}
				return 0
			}
		}
		ret, _, _ := def.Call(h, uintptr(event), a, b)
		return ret
	})
	icon, _, _ := user.NewProc("LoadIconW").Call(module(), 1)
	arrow, _, _ := user.NewProc("LoadCursorW").Call(0, 32512)
	cls := wndClass{Style: 3, Proc: proc, Module: module(), Icon: icon, Cursor: arrow, Name: wide(name)}
	registered, _, err := user.NewProc("RegisterClassW").Call(uintptr(unsafe.Pointer(&cls)))
	if registered == 0 {
		if w.ask {
			w.guard.close()
		}
		box(err.Error(), 16)
		return
	}
	width := min(w.canvas.px(1240), int(work.R-work.L)-16)
	height := min(w.canvas.px(850), int(work.B-work.T)-14)
	x := int(work.L) + (int(work.R-work.L)-width)/2
	y := int(work.T) + (int(work.B-work.T)-height)/2
	h, _, err := user.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(cls.Name)), uintptr(unsafe.Pointer(wide(title))), 0xcf0000, uintptr(x), uintptr(y), uintptr(width), uintptr(height), 0, 0, module(), 0)
	if h == 0 {
		if w.ask {
			w.guard.close()
		}
		box("Portlight window failed. "+err.Error(), 16)
		return
	}
	w.handle = h
	dwm := systemDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute")
	if dwm.Find() == nil {
		dark := uint32(1)
		color := uint32(rgb(bg))
		dwm.Call(h, 20, uintptr(unsafe.Pointer(&dark)), 4)
		dwm.Call(h, 35, uintptr(unsafe.Pointer(&color)), 4)
	}
	defer user.NewProc("DestroyWindow").Call(h)
	hwnd.Store(h)
	defer hwnd.Store(0)
	w.tray = notify(h, 0, "", "")
	w.trayLock = ""
	defer notify(h, 2, "", "")
	timer, _, _ := user.NewProc("SetTimer").Call(h, 1, 650, 0)
	if timer == 0 {
		if w.ask {
			w.guard.close()
		}
		box("Could not start the window refresh timer.", 16)
		return
	}
	w.tick()
	showWindow(h)
	var m msg
	get := user.NewProc("GetMessageW")
	trans := user.NewProc("TranslateMessage")
	dispatch := user.NewProc("DispatchMessageW")
	for {
		ok, _, _ := get.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ok) <= 0 {
			break
		}
		trans.Call(uintptr(unsafe.Pointer(&m)))
		dispatch.Call(uintptr(unsafe.Pointer(&m)))
	}
}
