package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func demoPolicy() policy {
	makeRule := func(name, path string, dir, action, proto int, port string) firewallRule {
		r := firewallRule{Name: name, Path: path, Direction: dir, Action: action, Protocol: proto, Enabled: -1, Local: "*", Remote: "*", Profiles: 2}
		if dir == 1 {
			r.LocalPorts = port
		} else {
			r.RemotePorts = port
		}
		return r
	}
	v := []firewallRule{
		makeRule("Portlight - example", "C:\\Apps\\DemoSync.exe", 2, 0, 6, "443"),
		makeRule("Calendar sync", "C:\\Apps\\Calendar.exe", 2, 1, 6, "443"),
		makeRule("Core Networking", "C:\\Windows\\System32\\svchost.exe", 1, 1, 17, "5353"),
		makeRule("Design studio", "C:\\Apps\\Studio.exe", 2, 1, 6, "443"),
		makeRule("File sharing", "System", 1, 1, 6, "445"),
		makeRule("Local development", "C:\\Apps\\Preview.exe", 1, 1, 6, "8000-8100"),
		makeRule("Mail notifications", "C:\\Apps\\Mail.exe", 2, 1, 6, "993"),
		makeRule("Media library", "C:\\Apps\\Player.exe", 1, 0, 17, "1900"),
		makeRule("Print service", "C:\\Windows\\System32\\spoolsv.exe", 1, 1, 6, ""),
		makeRule("Screen sharing", "C:\\Apps\\Screens.exe", 1, 1, 6, "9000"),
		makeRule("Work dashboard", "C:\\Apps\\Dashboard.exe", 2, 1, 6, "443"),
	}
	v[0].Managed = true
	v[0].Remote = "203.0.113.12"
	v[0].Profiles = 0x7fffffff
	v[1].Profiles = 7
	v[2].Group = "Core Networking"
	v[2].Service = "Dnscache"
	v[2].Profiles = 7
	v[3].Remote = "192.0.2.0/24"
	v[4].Enabled = 0
	v[4].Group = "File sharing"
	v[4].Remote = "LocalSubnet"
	v[5].Remote = "192.168.1.0/255.255.255.0"
	v[6].Enabled = 0
	v[7].Profiles = 4
	v[8].Group = "Printing"
	v[9].Remote = "2001:db8::1-2001:db8::ff"
	return policy{Catalog: buildCatalog(v), Checked: 1700032800}
}
func TestRuleFilters(t *testing.T) {
	s := snapshot{Policy: demoPolicy()}
	for i, want := range []int{11, 1, 6, 5, 9, 2, 2} {
		var f filters
		f.toggle(i)
		if n := len(inventory(s, f, "")); n != want {
			t.Errorf("%s got %d expected %d", filterNames[i], n, want)
		}
	}
	var f filters
	for _, i := range []int{2, 4, 6} {
		f.toggle(i)
	}
	if got := inventory(s, f, ""); len(got) != 1 || got[0].fw.Name != "File sharing" {
		t.Error("combination")
	}
	f.toggle(3)
	if len(inventory(s, f, "")) != 1 {
		t.Error("direction switch")
	}
	f.toggle(0)
	if f != (filters{}) {
		t.Fatal("filter reset")
	}
	for q, want := range map[string]int{"203.0.113.12:443": 1, "203.0.113.12:44": 0, "port:8050": 1, "port:80": 0, "tcp inbound": 4, "dNsCaChe": 1, "udp": 2, "Calendar.exe": 1, "192.168.1.4": 1, "192.0.2.33": 1, "2001:db8::50": 1, "2001:db8::100": 0, "192.168.13.4": 0, "disabled": 2} {
		if n := len(inventory(s, f, q)); n != want {
			t.Errorf("search %s got %d want %d", q, n, want)
		}
	}
	if len(s.Policy.Rules) != 0 {
		t.Fatal("non-Portlight rules entered block index")
	}
}
func TestDuplicateAndStale(t *testing.T) {
	a := demoPolicy().Catalog[1].firewallRule
	b := a
	b.Direction = 1
	r := buildCatalog([]firewallRule{a, b, b})
	for _, v := range r {
		if v.sameName != 3 {
			t.Fatal("collision missed")
		}
		if v.Direction == 1 && v.identical != 2 {
			t.Fatal("duplicate missed")
		}
	}
	q := editRequest{a.fingerprint(), "Enabled", "Disable"}
	if _, err := q.change(b); err == nil {
		t.Error("stale edit")
	}
	if _, err := q.change(a); err != nil {
		t.Error(err)
	}
	a.Description = "external edit"
	if _, err := q.change(a); err == nil {
		t.Error("stale description")
	}
}
func TestEdits(t *testing.T) {
	r := demoPolicy().Catalog[1].firewallRule
	for _, tc := range []struct {
		key, val string
		ok       bool
	}{
		{"LocalPorts", "80,443,9000-9090", true}, {"RemotePorts", "443, 8443", true}, {"RemotePorts", "99999", false}, {"LocalPorts", "0", false}, {"LocalPorts", "90-10", false}, {"LocalPorts", "3,*,4", false}, {"RemoteAddresses", "192.0.2.0/24, 2001:db8::a", true}, {"RemoteAddresses", "1.2.3.4-1.2.3.9", true}, {"RemoteAddresses", "2001:db8::1/32", false}, {"LocalAddresses", "foo.com", false}, {"Direction", "Inbound", true}, {"Action", "Block", true}, {"Profiles", "Public", true}, {"Enabled", "Enable", false}, {"Enabled", "Disable", true}, {"Delete", "", true}, {"Delete", "*", false}, {"Name", "oops", false}, {"Protocol", "UDP", true}, {"Protocol", "ICMP", false}, {"Description", "hello\nworld", false}, {"ApplicationName", "C:\\Apps\\New.exe", true}, {"ApplicationName", "*\\evil.exe", false}} {
		q := editRequest{r.fingerprint(), tc.key, tc.val}
		_, err := q.change(r)
		if (err == nil) != tc.ok {
			t.Errorf("%+v %v", tc, err)
		}
	}
	managed := demoPolicy().Catalog[0].firewallRule
	if _, err := (editRequest{managed.fingerprint(), "Action", "Allow"}).change(managed); err == nil {
		t.Fatal("managed target changed")
	}
	if _, err := (editRequest{managed.fingerprint(), "Profiles", "Private"}).change(managed); err != nil {
		t.Fatal(err)
	}
}
func TestRulesScreen(t *testing.T) {
	s := snapshot{Policy: demoPolicy(), Notify: true}
	for _, size := range [][2]int{{868, 483}, {888, 503}, {1120, 750}, {1224, 810}, {1700, 980}} {
		for state := 0; state < 4; state++ {
			p := panel{width: size[0], height: size[1], tab: 5, snap: s}
			p.rows = makeRows(s, 5, "")
			rule := p.rows[3].fw
			p.selected = rule.id
			if state > 0 {
				p.edit = &editor{rule: *rule, fields: fieldsFor(rule.firewallRule)}
				p.edit.selectField([]int{0, 0, 3, 6}[state])
			}
			c := &preview{}
			fmt.Fprintf(c, "<svg width='%d' height='%d' xmlns='http://www.w3.org/2000/svg' font-family='Inter'>", p.width, p.height)
			p.draw(c)
			c.WriteString("</svg>")
			for i, b := range p.hits {
				if b.x < 0 || b.y < 0 || b.x+b.w > p.width || b.y+b.h > p.height {
					t.Fatalf("offscreen %v %+v", size, b)
				}
				for _, a := range p.hits[i+1:] {
					if a.x < b.x+b.w && a.x+a.w > b.x && a.y < b.y+b.h && a.y+a.h > b.y {
						t.Fatalf("%v %d overlap %+v %+v", size, state, a, b)
					}
				}
			}
			if state == 0 && (!strings.Contains(c.String(), "Design studio") && p.visible >= 4 || len(p.hits) < 15) {
				t.Error("missing UI")
			}
			if dir := os.Getenv("PORTLIGHT_PREVIEW"); dir != "" {
				if err := os.WriteFile(fmt.Sprintf("%s/rules%d-%d.svg", dir, p.width, state), []byte(c.String()), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}
func TestResourceNames(t *testing.T) {
	for s, want := range map[string]int{"@FirewallAPI.dll,-12345": 12345, "@%SystemRoot%\\system32\\FirewallAPI.dll,-812": 812, "@C:\\Apps\\FirewallAPI.dll,-812": 0, "@evil.dll,-45": 0, "@FirewallAPI.dll,-2a": 0, "@FirewallAPI.dll,-999999": 0} {
		if firewallResourceID(s) != want {
			t.Error(s)
		}
	}
}
func TestNormalizedChanges(t *testing.T) {
	r := firewallRule{Remote: "198.51.100.0/255.255.255.0,192.0.2.1/255.255.255.255", LocalPorts: "80, 443"}
	q := editRequest{}
	if !q.applied(r, property{"RemoteAddresses", "192.0.2.1,198.51.100.0/24"}) || !q.applied(r, property{"LocalPorts", "443,80"}) {
		t.Fatal("canonical representation")
	}
	if q.applied(r, property{"RemoteAddresses", "192.0.2.1"}) || q.applied(r, property{"LocalPorts", "80"}) {
		t.Fatal("wrong value accepted")
	}
}

// Windows stores one IPv6 address as a range and one IPv4 address with a mask.
func TestStoredHostForms(t *testing.T) {
	for stored, want := range map[string]string{
		"192.0.2.1/255.255.255.255": "192.0.2.1",
		"2001:db8::1-2001:db8::1":   "2001:db8::1",
		"2001:db8::1/128":           "2001:db8::1",
	} {
		r := firewallRule{Name: "x", Remote: stored, RemotePorts: "443", Protocol: 6, Managed: true}
		if !(editRequest{}).applied(r, property{"RemoteAddresses", want}) {
			t.Error("edit not recognized", stored)
		}
		rows := inventory(snapshot{Policy: policy{Catalog: buildCatalog([]firewallRule{r})}}, filters{}, "")
		if target := targetText(want, 443); rows[0].middle != target || !strings.HasSuffix(r.heading(), target) {
			t.Error("rule shown with the wrong target", stored, rows[0].middle, r.heading())
		}
	}
	if (editRequest{}).applied(firewallRule{Remote: "2001:db8::1-2001:db8::2"}, property{"RemoteAddresses", "2001:db8::1"}) {
		t.Error("wider range accepted as one address")
	}
}
