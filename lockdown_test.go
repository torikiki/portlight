package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestHandshakeFilters(t *testing.T) {
	a := demoSnapshot().Live[0]
	s := snapshot{}
	for i, d := range []int{1, 2, 2, 0} {
		e := a
		e.Direction = d
		e.Port += uint16(i)
		s.Live = append(s.Live, e)
	}
	for i, n := range []int{4, 1, 2, 1} {
		p := panel{tab: 1, direction: i, snap: s, query: "msedge"}
		p.connections()
		if p.connectionCount != n || p.counts != [4]int{4, 1, 2, 1} || i == 0 && len(p.rows) != 3 {
			t.Fatal(i, p.rows)
		}
		for _, row := range p.rows {
			for _, e := range row.rows {
				if i != 0 && e.direction() != i {
					t.Fatal("hidden session in group")
				}
			}
		}
		p.individual = true
		p.connections()
		if len(p.rows) != n {
			t.Fatal("flat count")
		}
		p.query = "pid 99"
		p.connections()
		if len(p.rows) != 0 {
			t.Fatal("search")
		}
	}
}
func TestLockPlans(t *testing.T) {
	for _, m := range []int{-1, 0, 1, 2, 3, 4} {
		for _, minutes := range []int{-1, 0, 1, 5, 15, 30, 60, 61} {
			for _, lan := range []bool{false, true} {
				p := lockPlan{m, lan, minutes}
				ok := m >= 1 && m <= 3 && (minutes == 0 || minutes == 5 || minutes == 15 || minutes == 30 || minutes == 60)
				if p.valid() != ok {
					t.Fatal(p)
				}
				rows := p.rules()
				if !ok || minutes > 0 {
					if len(rows) > 0 {
						t.Fatal("unexpected persistent rules")
					}
					continue
				}
				if checkOwned(rows) != nil || savedLock(buildCatalog(rows)) != (lockState{lockPlan: p}) {
					t.Fatal("readback", p, rows)
				}
				for _, r := range rows {
					if r.Direction&p.Mode == 0 || r.canChange() || r.Protocol != 256 || r.Action != 0 || r.Profiles != 0x7fffffff || r.Enabled != -1 {
						t.Fatal(r)
					}
					if checkOwned([]firewallRule{r, r}) == nil {
						t.Fatal("duplicate")
					}
					r.Description = "other"
					if checkOwned([]firewallRule{r}) == nil {
						t.Fatal("wrong owner")
					}
				}
			}
		}
	}
}
func TestLockScope(t *testing.T) {
	for _, addr := range []string{"1.1.1.1", "8.8.8.8", "169.255.0.1", "192.169.2.3", "2001:4860:4860::8888", "2606:4700::1111", "64:ff9b::abc", "10.0.0.2", "172.16.0.1", "172.31.255.255", "192.168.10.1", "100.65.1.1", "169.254.1.1", "127.0.0.1", "::1", "fc00::23", "fd04::1", "fe80::abcd", "ff02::1", "224.0.0.1", "255.255.255.255"} {
		ip := netip.MustParseAddr(addr)
		hits := 0
		for _, part := range strings.Split(internetRanges, ",") {
			a, b, _ := strings.Cut(part, "-")
			low, high := netip.MustParseAddr(a), netip.MustParseAddr(b)
			if low.Compare(high) > 0 {
				t.Fatal("inverted range")
			}
			if low.Is4() == ip.Is4() && ip.Compare(low) >= 0 && ip.Compare(high) <= 0 {
				hits++
			}
		}
		if hits > 1 || (hits == 1) != (scope(ip) == "External") {
			t.Fatal(ip, hits, scope(ip))
		}
	}
}
func TestLockRollback(t *testing.T) {
	for _, failure := range []int{0, 1, 2} {
		var rows []firewallRule
		plan := lockPlan{Mode: both}
		add := func(r firewallRule) error {
			if failure == 1 && len(rows) == 1 {
				return errors.New("injected")
			}
			if failure == 2 {
				r.Enabled = 0
			}
			rows = append(rows, r)
			return nil
		}
		read := func() ([]firewallRule, error) { return append([]firewallRule(nil), rows...), nil }
		remove := func(r firewallRule) error {
			for i, v := range rows {
				if r == v {
					rows = append(rows[:i], rows[i+1:]...)
					return nil
				}
			}
			t.Fatal("missing rule")
			return nil
		}
		err := installVerified(plan, add, read, remove)
		if failure == 0 && (err != nil || len(rows) != 2) || failure != 0 && (err == nil || len(rows) != 0) {
			t.Fatal(failure, err, rows)
		}
	}
}
func TestDashboardAndLockdown(t *testing.T) {
	s := demoSnapshot()
	for i := range s.Live {
		s.Live[i].Direction = outbound
		if i%5 == 1 {
			s.Live[i].Direction = inbound
		}
		if i%14 == 1 {
			s.Live[i].Direction = 0
		}
	}
	for _, size := range [][2]int{{868, 483}, {888, 503}, {1060, 620}, {1120, 750}, {1224, 810}, {1440, 900}, {1700, 980}} {
		for _, tab := range []int{dashboard, lockdown, 1, 5} {
			for state := 0; state < 2; state++ {
				p := panel{snap: s, width: size[0], height: size[1], tab: tab, plan: lockPlan{Mode: 3, Minutes: 5}}
				if tab == 1 {
					p.snap = groupDemo()
					for i := range p.snap.Live {
						p.snap.Live[i].Direction = 2
						if i == 15 {
							p.snap.Live[i].Direction = 1
						}
					}
					p.connections()
					p.selected = p.rows[1].id
					p.setOpen(p.selected, true)
					p.connections()
				}
				if tab == 5 {
					p.rows = makeRows(s, 5, "")
				}
				if state == 1 {
					p.locked = lockState{lockPlan: lockPlan{Mode: both, LAN: true}}
				}
				c := &preview{}
				fmt.Fprintf(c, "<svg width='%d' height='%d' xmlns='http://www.w3.org/2000/svg' xmlns:xlink='http://www.w3.org/1999/xlink' font-family='Inter'>", p.width, p.height)
				p.draw(c)
				c.WriteString("</svg>")
				actions := map[string]bool{}
				for i, b := range p.hits {
					actions[b.action] = true
					if b.x < 0 || b.y < 0 || b.x+b.w > p.width || b.y+b.h > p.height {
						t.Fatalf("%v tab %d offscreen %+v", size, tab, b)
					}
					for _, a := range p.hits[i+1:] {
						if a.x < b.x+b.w && a.x+a.w > b.x && a.y < b.y+b.h && a.y+a.h > b.y {
							t.Fatalf("%v tab %d overlap %+v %+v", size, tab, a, b)
						}
					}
				}
				showShortcuts := state == 0 && (tab == dashboard || tab == 1)
				if actions[blockAllIn] != showShortcuts || actions[blockAllOut] != showShortcuts {
					t.Fatal("unexpected lockdown shortcuts", size, tab, state, actions)
				}
				if !actions["tab7"] || !actions["tab6"] || actions["unlock"] != (state == 1) || actions["applyLock"] != (state == 0 && tab == lockdown) {
					t.Fatal(size, tab, state, actions)
				}
				if dir := os.Getenv("PORTLIGHT_PREVIEW"); dir != "" {
					if err := os.WriteFile(fmt.Sprintf("%s/page-%d-%d-%d.svg", dir, tab, p.width, state), []byte(c.String()), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
}

func TestBlockAllShortcuts(t *testing.T) {
	for action, mode := range map[string]int{blockAllIn: inbound, blockAllOut: outbound} {
		p := panel{tab: 1, snap: demoSnapshot(), width: 1224, height: 810, query: "filtered", direction: both ^ mode, plan: lockPlan{Mode: both, Minutes: 0}}
		if !p.prepareBlockAll(action) || p.plan != (lockPlan{Mode: mode, LAN: true, Minutes: 5}) {
			t.Fatalf("%s prepared %+v", action, p.plan)
		}
		if p.hasLock() || p.waiting || p.busy || len(p.plan.rules()) != 0 {
			t.Fatal("shortcut must only prepare a timed review")
		}
		prompt := p.plan.prompt()
		for _, piece := range []string{lockModes[mode], "Internet + LAN", "5 min", p.plan.explanation(), "all apps and users"} {
			if !strings.Contains(prompt, piece) {
				t.Fatalf("missing %s in %s", piece, prompt)
			}
		}
		p.tab = lockdown
		c := &preview{}
		fmt.Fprintf(c, "<svg width='%d' height='%d' xmlns='http://www.w3.org/2000/svg' font-family='Inter'>", p.width, p.height)
		p.draw(c)
		c.WriteString("</svg>")
		if !strings.Contains(c.String(), "Review "+strings.ToLower(lockModes[mode])+" block") {
			t.Fatal("review direction")
		}
		if dir := os.Getenv("PORTLIGHT_PREVIEW"); dir != "" {
			if err := os.WriteFile(fmt.Sprintf("%s/%s.svg", dir, action), []byte(c.String()), 0600); err != nil {
				t.Fatal(err)
			}
		}
		p.plan.Minutes = 0
		rules := p.plan.rules()
		if len(rules) != 1 || rules[0].Direction != mode || rules[0].Remote != "*" || rules[0].Path != "" || rules[0].Service != "" {
			t.Fatal(rules)
		}
		for _, blocked := range []panel{{ask: true}, {waiting: true}, {edit: &editor{}}, {locked: lockState{Problem: true}}, {locked: lockState{lockPlan: p.plan}}} {
			if blocked.prepareBlockAll(action) || blocked.plan != (lockPlan{}) {
				t.Fatal("overrode protected state", action)
			}
		}
	}
	p := panel{}
	if p.prepareBlockAll("dir1") || p.prepareBlockAll("jump2") || p.plan != (lockPlan{}) {
		t.Fatal("filter must not set lockdown")
	}
}
