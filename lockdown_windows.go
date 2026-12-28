package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var acceptLayers = []guid{
	{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}},
	{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}},
}
var remoteKey = guid{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}

// One block per selected ALE authorization layer and disjoint address range.
// No user condition, exemptions, permit filters or changes to profile defaults.
func (g *gate) addLock(layer guid, lo, hi netip.Addr) error {
	conds := []wCond{{flagsKey, 8, wValue{3, 1}}}
	var pin runtime.Pinner
	defer pin.Unpin()
	if lo.IsValid() {
		bounds := new([2]wValue)
		pin.Pin(bounds)
		for i, a := range []netip.Addr{lo, hi} {
			if a.Is4() {
				bounds[i] = wValue{3, uintptr(binary.BigEndian.Uint32(a.AsSlice()))}
			} else {
				b := a.As16()
				pin.Pin(&b)
				bounds[i] = wValue{11, uintptr(unsafe.Pointer(&b))}
			}
		}
		conds = append(conds, wCond{remoteKey, 5, wValue{0x102, uintptr(unsafe.Pointer(bounds))}})
	}
	f := wFilter{Display: display{Name: wide("Portlight temporary lockdown")}, Layer: layer, Sub: g.key, N: uint32(len(conds)), Conds: &conds[0], Action: wAction{Type: 4097}}
	rc, _, _ := fw.NewProc("FwpmFilterAdd0").Call(g.engine, uintptr(unsafe.Pointer(&f)), 0, 0)
	return apiErr("Install lockdown", rc)
}
func (g *gate) temporary(l lockPlan) error {
	sess := wSession{Display: display{Name: wide("Portlight timed lockdown")}, Flags: 1, Wait: 3000}
	rc, _, _ := fw.NewProc("FwpmEngineOpen0").Call(0, 10, 0, uintptr(unsafe.Pointer(&sess)), uintptr(unsafe.Pointer(&g.engine)))
	if rc != 0 {
		return apiErr("Open filtering session", rc)
	}
	rand.Read(unsafe.Slice((*byte)(unsafe.Pointer(&g.key)), 16))
	return g.transaction(func() error {
		sub := wLayer{Key: g.key, Display: display{Name: wide("Portlight timed lockdown")}, Weight: 0x6000}
		rc, _, _ := fw.NewProc("FwpmSubLayerAdd0").Call(g.engine, uintptr(unsafe.Pointer(&sub)), 0)
		if rc != 0 {
			return apiErr("Create filter group", rc)
		}
		for i, layers := range [][]guid{acceptLayers, connectLayers} {
			if l.Mode&(i+1) == 0 {
				continue
			}
			for family, layer := range layers {
				if l.LAN {
					if err := g.addLock(layer, netip.Addr{}, netip.Addr{}); err != nil {
						return err
					}
					continue
				}
				for _, part := range strings.Split(internetRanges, ",") {
					a, b, _ := strings.Cut(part, "-")
					low := netip.MustParseAddr(a)
					if low.Is6() != (family == 1) {
						continue
					}
					if err := g.addLock(layer, low, netip.MustParseAddr(b)); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
}

func lockInventory(rules *object) ([]firewallRule, error) {
	var found []firewallRule
	err := eachRule(rules, func(o *object) {
		if lockName(o.get("Name")) {
			found = append(found, readFull(o))
		}
	})
	if err != nil {
		return nil, err
	}
	if err := checkOwned(found); err != nil {
		return nil, err
	}
	return found, nil
}

func removeLock(rules *object, r firewallRule) error {
	rows, err := lockInventory(rules)
	if err != nil {
		return err
	}
	for _, v := range rows {
		if v.Name != r.Name {
			continue
		}
		if v.fingerprint() != r.fingerprint() {
			return errors.New("Lockdown rule changed. Refresh and retry.")
		}
		out, err := rules.call("Remove", 1, r.Name)
		out.free()
		return err
	}
	return nil
}
func createLock(rules *object, r firewallRule) error {
	o, err := makeObject(&clsRule)
	if err != nil {
		return err
	}
	defer o.release()
	for _, prop := range []property{{"Name", r.Name}, {"Description", r.Description}, {"Protocol", 256}, {"RemoteAddresses", r.Remote}, {"Direction", r.Direction}, {"Profiles", r.Profiles}, {"Action", 0}, {"Enabled", true}} {
		v, err := o.call(prop.k, 4, prop.v)
		v.free()
		if err != nil {
			return err
		}
	}
	n, err := namedCount(rules, r.Name)
	if err != nil {
		return err
	}
	if n != 0 {
		return errors.New("Lockdown rule name already exists.")
	}
	v, err := rules.call("Add", 1, o)
	v.free()
	return err
}
func persistentLock(l lockPlan, restore bool) error {
	return firewall(func(p, rules *object) error {
		before, err := lockInventory(rules)
		if err != nil {
			return err
		}
		if restore {
			for _, r := range before {
				if err := removeLock(rules, r); err != nil {
					return err
				}
			}
			left, err := lockInventory(rules)
			if err != nil {
				return err
			}
			if len(left) != 0 {
				return errors.New("Some blocks remain. Review Windows Firewall.")
			}
			return nil
		}
		if len(before) > 0 {
			return errors.New("Restore existing lockdown rules before starting a new block.")
		}
		if l.Minutes != 0 {
			return nil
		}
		if p.number("LocalPolicyModifyState", nil) != 0 {
			return errors.New("Cannot verify local firewall control. Check managed policy.")
		}
		for _, profile := range []int{1, 2, 4} {
			if p.number("FirewallEnabled", profile) != -1 {
				return errors.New("Windows Firewall must be on for all profiles. No settings changed.")
			}
		}
		return installVerified(l, func(r firewallRule) error { return createLock(rules, r) }, func() ([]firewallRule, error) { return lockInventory(rules) }, func(r firewallRule) error { return removeLock(rules, r) })
	})
}

type lockRequest struct {
	Plan    lockPlan
	Restore bool
	PID     uint32
	Key     string
}

func lockEvent(key, suffix string) *uint16 { return wide("Local\\PortlightLock-" + key + suffix) }
func lockHelper(val string) int {
	data, err := base64.RawURLEncoding.DecodeString(val)
	var q lockRequest
	if err != nil || len(data) > 1024 || json.Unmarshal(data, &q) != nil || !q.Plan.valid() || q.PID == 0 || len(q.Key) != 32 {
		return 1
	}
	if _, err = hex.DecodeString(q.Key); err != nil {
		return 1
	}
	parent, err := syscall.OpenProcess(syscall.SYNCHRONIZE|0x1000, false, q.PID)
	if err != nil {
		return 1
	}
	defer syscall.CloseHandle(parent)
	file, _ := os.Executable()
	a, e1 := identity(q.PID)
	b, e2 := identity(uint32(os.Getpid()))
	if e1 != nil || e2 != nil || a == "" || a != b || file == "" || !strings.EqualFold(file, processName(q.PID)) {
		box("Use the same Windows administrator account as the monitor.", 16)
		return 1
	}
	prompt := q.Plan.prompt()
	if q.Restore {
		prompt = "Remove only Portlight network lockdown rules for this PC?\n\nThis restores the previous firewall behavior. Other rules and app blocks remain in place."
	}
	if box(prompt, 0x134) != 6 {
		return 2
	}
	mutex, _, err := kernel.NewProc("CreateMutexW").Call(0, 0, uintptr(unsafe.Pointer(wide("Global\\PortlightLockdown25"))))
	if mutex != 0 {
		defer syscall.CloseHandle(syscall.Handle(mutex))
	}
	if mutex == 0 || err == syscall.Errno(183) {
		box("Another lockdown session is running. Stop it in its original window.", 48)
		return 1
	}
	if rc, _ := syscall.WaitForSingleObject(parent, 0); rc != 258 {
		return 2
	}
	if err := persistentLock(q.Plan, q.Restore); err != nil {
		box(err.Error()+"\n\nCheck Lockdown and Windows Firewall before continuing.", 16)
		return 1
	}
	if q.Restore || q.Plan.Minutes == 0 {
		return 0
	}
	ready, _, _ := kernel.NewProc("OpenEventW").Call(2, 0, uintptr(unsafe.Pointer(lockEvent(q.Key, "ready"))))
	if ready == 0 {
		return 1
	}
	defer syscall.CloseHandle(syscall.Handle(ready))
	stop, _, _ := kernel.NewProc("OpenEventW").Call(syscall.SYNCHRONIZE, 0, uintptr(unsafe.Pointer(lockEvent(q.Key, "stop"))))
	if stop == 0 {
		return 1
	}
	defer syscall.CloseHandle(syscall.Handle(stop))
	g := &gate{}
	defer g.close()
	if err := g.temporary(q.Plan); err != nil {
		g.close()
		box(err.Error()+"\nNo temporary lockdown started.", 16)
		return 1
	}
	end := time.Now().Add(time.Duration(q.Plan.Minutes) * time.Minute)
	if ok, _, _ := kernel.NewProc("SetEvent").Call(ready); ok == 0 {
		return 1
	}
	for time.Now().Before(end) && time.Now().UnixMilli() < end.UnixMilli() {
		if rc, _ := syscall.WaitForSingleObject(parent, 0); rc != 258 {
			break
		}
		if rc, _ := syscall.WaitForSingleObject(syscall.Handle(stop), 250); rc != 258 {
			break
		}
	}
	return 0
}

type lockRun struct {
	request     lockRequest
	ready, stop syscall.Handle
	done        chan error
	active      lockState
}

func (r *lockRun) close() {
	for _, h := range []syscall.Handle{r.ready, r.stop} {
		if h != 0 {
			syscall.CloseHandle(h)
		}
	}
}
func (w *window) launchLock(restore bool) {
	if w.busy {
		w.notice = "Waiting for another action. Retry when it finishes."
		return
	}
	if w.ask || w.runLock != nil || !w.plan.valid() {
		return
	}
	if !restore && (w.locked.Mode != 0 || w.locked.Problem || w.asking || w.snap.Policy.Checked == 0) {
		w.notice = "Check existing rules and close Ask mode first."
		return
	}
	exe, err := os.Executable()
	if err != nil {
		w.notice = err.Error()
		return
	}
	var buf [16]byte
	rand.Read(buf[:])
	r := &lockRun{request: lockRequest{w.plan, restore, uint32(os.Getpid()), hex.EncodeToString(buf[:])}, done: make(chan error, 1)}
	for suffix, dst := range map[string]*syscall.Handle{"ready": &r.ready, "stop": &r.stop} {
		h, _, err := kernel.NewProc("CreateEventW").Call(0, 1, 0, uintptr(unsafe.Pointer(lockEvent(r.request.Key, suffix))))
		*dst = syscall.Handle(h)
		if h == 0 || err == syscall.Errno(183) {
			r.close()
			w.notice = "Unable to prepare lockdown controls."
			return
		}
	}
	data, _ := json.Marshal(r.request)
	w.runLock = r
	w.waiting = true
	w.busy = true
	w.paused = false
	go func() { r.done <- elevate(exe, "--lockdown "+base64.RawURLEncoding.EncodeToString(data)) }()
}
func (w *window) pollLock() {
	s := w.svc
	s.Lock()
	current := s.Policy
	s.Unlock()
	if !w.lockPending || current.Revision != w.lockRevision {
		w.lockPending = false
		w.locked = savedLock(current.Catalog)
	}
	if (current.Checked == 0 || current.Warning != "") && w.locked.Mode != 0 {
		w.locked.Problem = true
	}
	r := w.runLock
	if r == nil {
		return
	}
	select {
	case err := <-r.done:
		r.close()
		w.runLock = nil
		w.waiting = false
		if r.active.Mode == 0 {
			w.busy = false
		}
		w.notice = "Lockdown rules saved. Other firewall rules still apply."
		if r.request.Restore || r.request.Plan.Minutes > 0 {
			w.notice = "Lockdown ended. Other firewall rules still apply."
		}
		if err != nil {
			w.notice = err.Error()
		} else if !r.request.Restore && r.request.Plan.Minutes == 0 {
			w.lockRevision = current.Revision
			w.lockPending = true
			w.locked = lockState{lockPlan: r.request.Plan}
		} else if r.request.Restore {
			w.lockRevision = current.Revision
			w.lockPending = true
			w.locked = lockState{}
		}
		go s.refresh()
	default:
		if r.active.Mode == 0 {
			if rc, _ := syscall.WaitForSingleObject(r.ready, 0); rc == 0 {
				r.active = lockState{lockPlan: r.request.Plan, Deadline: time.Now().Add(time.Minute * time.Duration(r.request.Plan.Minutes)).Round(0)}
				w.waiting = false
				w.busy = false
				w.notice = "Timed lockdown active. Quit or restore to end early."
			}
		}
		if r.active.Mode != 0 {
			w.locked = r.active
		}
	}
}
func (w *window) lockCommand(a string) bool {
	switch a {
	case "unlock":
		if w.runLock != nil {
			if w.runLock.active.Mode != 0 {
				kernel.NewProc("SetEvent").Call(uintptr(w.runLock.stop))
				w.notice = "Ending timed lockdown…"
			}
		} else {
			w.launchLock(true)
		}
	case "applyLock":
		w.launchLock(false)
	case "internet", "everything":
		w.plan.LAN = a == "everything"
	case "dir0", "dir1", "dir2", "dir3":
		w.direction = int(a[3] - '0')
		w.offset = 0
		w.selected = ""
	case "flow1", "flow2", "flow3":
		w.plan.Mode = int(a[4] - '0')
	case "time0", "time1", "time2", "time3", "time4":
		w.plan.Minutes = durations[int(a[4]-'0')]
	case "jump1", "jump2", "jump3":
		w.direction = int(a[4] - '0')
		w.tab = 1
		w.selected = ""
		w.query = ""
		w.offset = 0
	default:
		return false
	}
	return true
}
func (w *window) trayMenu() {
	menu, _, _ := user.NewProc("CreatePopupMenu").Call()
	if menu == 0 {
		showWindow(w.handle)
		return
	}
	defer user.NewProc("DestroyMenu").Call(menu)
	for i, name := range []string{"Open Portlight", "Block all incoming…", "Block all outgoing…", "Network lockdown…", "Restore connectivity", "Quit Portlight"} {
		flags := uintptr(0)
		if (i == 4 && !w.hasLock()) || ((i == 1 || i == 2) && (w.hasLock() || w.waiting || w.edit != nil)) {
			flags = 1
		}
		user.NewProc("AppendMenuW").Call(menu, flags, uintptr(i+1), uintptr(unsafe.Pointer(wide(name))))
	}
	var pt [2]int32
	user.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&pt)))
	user.NewProc("SetForegroundWindow").Call(w.handle)
	id, _, _ := user.NewProc("TrackPopupMenu").Call(menu, 0x102, uintptr(pt[0]), uintptr(pt[1]), 0, w.handle, 0)
	post.Call(w.handle, 0, 0, 0)
	if id == 0 {
		return
	}
	showWindow(w.handle)
	if id == 6 {
		w.command(hit{action: "quit"})
		return
	}
	switch id {
	case 2:
		w.command(hit{action: blockAllIn})
	case 3:
		w.command(hit{action: blockAllOut})
	case 4:
		w.command(hit{action: "tab7"})
		if !w.hasLock() && !w.waiting {
			w.command(hit{action: "flow3"})
		}
	case 5:
		w.command(hit{action: "tab7"})
		w.command(hit{action: "unlock"})
	}
}

// A red lock and scope remain visible in the notification area while the
// dashboard is hidden. Refresh only when the status or countdown changes.
func (w *window) indicateLock() {
	if !w.tray {
		return
	}
	status := ""
	if w.hasLock() {
		status = w.locked.status()
	}
	if status == w.trayLock {
		return
	}
	icon := uintptr(1)
	tip := "Portlight  |  Click to open, right-click for network controls"
	if status != "" {
		icon = 2
		tip = "Portlight   |   Lockdown   |   " + status
	}
	d := notifyData{Wnd: w.handle, ID: 1, Flags: 6}
	d.Size = uint32(unsafe.Sizeof(d))
	d.Icon, _, _ = user.NewProc("LoadIconW").Call(module(), icon)
	copy(d.Tip[:], syscall.StringToUTF16(tip))
	if ok, _, _ := trayIcon.Call(1, uintptr(unsafe.Pointer(&d))); ok != 0 {
		w.trayLock = status
	}
}
