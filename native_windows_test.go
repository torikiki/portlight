package main

import (
	"os"
	"testing"
)

// Tests that change firewall rules call this first.
func liveOnly(t *testing.T) {
	t.Helper()
	if os.Getenv("PORTLIGHT_LIVE") != "1" {
		t.Skip("set PORTLIGHT_LIVE=1 on a disposable Windows machine")
	}
}

// These Windows-only smoke tests read local state. The ones that change
// firewall rules are skipped unless PORTLIGHT_LIVE is set.
func TestNativeTables(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		for _, udp := range []bool{false, true} {
			if _, err := table(v6, udp); err != nil {
				t.Errorf("v6=%v UDP=%v: %v", v6, udp, err)
			}
		}
	}
	if processName(uint32(os.Getpid())) == "" {
		t.Error("could not resolve our own process")
	}
	if _, err := counters(); err != nil {
		t.Error(err)
	}
}
func TestNativeFirewallRead(t *testing.T) {
	p, err := (windowsHost{}).readPolicy()
	if err != nil {
		t.Fatal(err)
	}
	t.Log("Windows rules", len(p.Catalog), "Portlight blocks", len(p.Rules))
	if len(p.Catalog) < len(p.Rules) {
		t.Error("missing Windows rules")
	}
	if p.Warning != "" {
		t.Log(p.Warning)
	}
}

// Opt-in, for a disposable machine. The rules only match documentation
// addresses, which are never routed, and each one is removed again.
func TestNativeRuleRoundTrip(t *testing.T) {
	liveOnly(t)
	blocked := func(c change) bool {
		t.Helper()
		p, err := (windowsHost{}).readPolicy()
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range p.Catalog {
			if r.Name == c.key() {
				t.Logf("stored as %q, program %q, port %q", r.Remote, r.Path, r.RemotePorts)
			}
		}
		for _, r := range p.Rules {
			if r.key() == c.key() {
				return r.Enabled
			}
		}
		return false
	}
	for _, c := range []change{
		{"block", "", "192.0.2.1", 9},
		{"block", "", "2001:db8::1", 9},
		{"block", "C:\\Portlight test\\demo.exe", "192.0.2.1", 0},
	} {
		if blocked(c) {
			t.Fatal("test rule already exists", c)
		}
		undo := c
		undo.Action = "remove"
		if err := editRule(c); err != nil {
			t.Error("add", c, err)
			blocked(c)
			editRule(undo)
			continue
		}
		if !blocked(c) {
			t.Error("new rule not listed", c)
		}
		if editRule(c) == nil {
			t.Error("duplicate rule accepted", c)
		}
		if err := editRule(undo); err != nil {
			t.Error("remove", c, err)
		}
		if blocked(c) {
			t.Error("removed rule still listed", c)
		}
	}
}

// Windows rewrites addresses when it stores them. Rule edits and lockdown
// compare the stored value with the request. This rule is never enabled.
func TestNativeAddressFormats(t *testing.T) {
	liveOnly(t)
	const name = "Portlight test, address formats"
	err := firewall(func(_, rules *object) error {
		if n, err := namedCount(rules, name); err != nil || n != 0 {
			t.Fatal("test rule already exists", n, err)
		}
		o, err := makeObject(&clsRule)
		if err != nil {
			return err
		}
		defer o.release()
		for _, prop := range []property{{"Name", name}, {"Protocol", 256}, {"Direction", 2}, {"Action", 0}, {"Enabled", false}} {
			v, err := o.call(prop.k, 4, prop.v)
			v.free()
			if err != nil {
				return err
			}
		}
		v, err := rules.call("Add", 1, o)
		v.free()
		if err != nil {
			return err
		}
		defer func() {
			v, err := rules.call("Remove", 1, name)
			v.free()
			if err != nil {
				t.Error("remove", err)
			}
		}()
		each := func(fn func(*object)) {
			if err := eachRule(rules, func(o *object) {
				if o.get("Name") == name {
					fn(o)
				}
			}); err != nil {
				t.Error(err)
			}
		}
		for _, want := range []string{"192.0.2.1", "192.0.2.0/24", "192.0.2.1-192.0.2.9", "2001:db8::1", "2001:db8::/32", "2001:db8::1-2001:db8::9", "198.51.100.0/24,2001:db8::1,192.0.2.7", internetRanges} {
			prop := property{"RemoteAddresses", want}
			each(func(o *object) {
				v, err := o.call(prop.k, 4, prop.v)
				v.free()
				if err != nil {
					t.Error(want, err)
				}
			})
			each(func(o *object) {
				r := readFull(o)
				if !(editRequest{}).applied(r, prop) {
					t.Errorf("%s stored as %s", want, r.Remote)
				}
				if want == internetRanges && !matchesScope(r.Remote, false) {
					t.Errorf("lockdown ranges stored as %s", r.Remote)
				}
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Chart lines must stay close to their samples, even at a steep spike.
func TestNativeSpikeStaysInBounds(t *testing.T) {
	const w, h, apex, base, width = 60, 260, 100, 180, 5
	dc, _, _ := gdi.NewProc("CreateCompatibleDC").Call(0)
	if dc == 0 {
		t.Fatal("no memory DC")
	}
	defer gdi.NewProc("DeleteDC").Call(dc)
	bm, _, _ := gdi.NewProc("CreateBitmap").Call(w, h, 1, 32, 0)
	if bm == 0 {
		t.Fatal("no bitmap")
	}
	prev, _, _ := selectObj.Call(dc, bm)
	defer func() {
		selectObj.Call(dc, prev)
		del.Call(bm)
	}()
	gdi.NewProc("PatBlt").Call(dc, 0, 0, w, h, 0x42)
	s := surface{dc: dc, scale: 1}
	defer s.begin()()
	if !s.plus {
		t.Skip("GDI+ unavailable")
	}
	if !s.stroke([]point{{10, base}, {20, apex}, {30, base}, {40, apex}, {50, base}}, 0xffffff, width) {
		t.Fatal("stroke failed")
	}
	first, last := -1, -1
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			if c, _, _ := gdi.NewProc("GetPixel").Call(dc, uintptr(x), uintptr(y)); c&0xffffff != 0 {
				if first < 0 {
					first = y
				}
				last = y
			}
		}
	}
	t.Log("Rows drawn", first, "to", last)
	if first < 0 || first < apex-width || last > base+width {
		t.Errorf("spike drawn from %d to %d for samples between %d and %d", first, last, apex, base)
	}
}

func TestNativeObservations(t *testing.T) {
	t.Log("Service PIDs", len(serviceNames()))
	file, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if v := embeddedSignature(file); v.Status == "" {
		t.Error("empty verification result")
	} else {
		t.Log("Test executable", v)
	}
	for _, name := range []string{"\\kernel32.dll", "\\cmd.exe", "\\svchost.exe"} {
		t.Log(name, embeddedSignature(systemDir+name))
	}
	for _, six := range []bool{false, true} {
		rows, err := table(six, false)
		if err != nil {
			t.Error(err)
			continue
		}
		for _, row := range rows {
			if _, _, ok := statsRow(row); !ok {
				continue
			}
			_, on, ok := readTCP(row)
			t.Log("Counter readable", ok, "enabled", on, "direction", directionNames[tcpDirection(row)])
			break
		}
	}
}
