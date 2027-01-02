package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Full Windows inventory is separate from the small set of validated
// outbound blocks used for application badges and targeted rule actions.
type firewallRule struct {
	Display                                                      string `json:"-"`
	Name, Description, Group, Path, Service, Package, Interfaces string
	Local, Remote, LocalPorts, RemotePorts, ICMP                 string
	Direction, Action, Protocol, Profiles, Enabled               int
	Managed                                                      bool
}
type item struct {
	firewallRule
	id, terms           string
	sameName, identical int
}
type filters struct {
	portlight, disabled bool
	direction, action   int
}

var filterNames = []string{"All rules", "Portlight", "Inbound", "Outbound", "Allowed", "Blocked", "Disabled"}

func (f filters) active(i int) bool {
	switch i {
	case 0:
		return f == (filters{})
	case 1:
		return f.portlight
	case 2, 3:
		return f.direction == i-1
	case 4, 5:
		return f.action == i-3
	case 6:
		return f.disabled
	}
	return false
}
func (f *filters) toggle(i int) {
	switch i {
	case 0:
		*f = filters{}
	case 1:
		f.portlight = !f.portlight
	case 2, 3:
		if f.active(i) {
			f.direction = 0
		} else {
			f.direction = i - 1
		}
	case 4, 5:
		if f.active(i) {
			f.action = 0
		} else {
			f.action = i - 3
		}
	case 6:
		f.disabled = !f.disabled
	}
}
func (f filters) accepts(r firewallRule) bool {
	if f.portlight && !r.Managed || f.disabled && r.Enabled != 0 || f.direction != 0 && r.Direction != f.direction {
		return false
	}
	return f.action == 0 || f.action == 1 && r.Action == 1 || f.action == 2 && r.Action == 0
}
func (r firewallRule) fingerprint() string {
	data, _ := json.Marshal(r)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
func (r firewallRule) dir() string {
	switch r.Direction {
	case 1:
		return "Inbound"
	case 2:
		return "Outbound"
	}
	return "Unknown"
}
func (r firewallRule) action() string {
	switch r.Action {
	case 1:
		return "Allow"
	case 0:
		return "Block"
	}
	return "Unknown"
}
func (r firewallRule) state() string {
	switch r.Enabled {
	case -1:
		return "Enabled"
	case 0:
		return "Disabled"
	}
	return "Unknown"
}
func protocol(n int) string {
	switch n {
	case 256:
		return "Any"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 1:
		return "ICMPv4"
	case 58:
		return "ICMPv6"
	case 47:
		return "GRE"
	case 50:
		return "ESP"
	case 51:
		return "AH"
	case -999:
		return "Unknown"
	}
	return "IP " + number(n)
}
func profiles(n int) string {
	if n == 0x7fffffff || n == 7 {
		return "All profiles"
	}
	if n < 1 || n > 7 {
		return "Unknown"
	}
	var parts []string
	for i, v := range []string{"Domain", "Private", "Public"} {
		if n&(1<<i) != 0 {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, ", ")
}
func anyValue(s string) string {
	if s == "" || s == "*" {
		return "Any"
	}
	return s
}
func (r firewallRule) program() string {
	if r.Path != "" && r.Path != "*" {
		return base(r.Path)
	}
	if r.Package != "" && r.Package != "*" {
		return r.Package
	}
	if r.Service != "" && r.Service != "*" {
		return r.Service
	}
	return "All apps"
}
func (r firewallRule) caution() bool {
	p := strings.ToLower(r.Path)
	n := strings.ToLower(r.Name)
	return r.Group != "" || r.Service != "" && r.Service != "*" || r.Package != "" && r.Package != "*" || strings.HasPrefix(n, "@") || strings.Contains(n, "windows") || strings.Contains(n, "microsoft") || strings.HasPrefix(p, "%systemroot%") || strings.HasPrefix(p, "%windir%") || strings.Contains(p, "\\windows\\") || strings.EqualFold(p, "system") || strings.Contains(p, "\\windowsapps\\")
}

// A Portlight block covers one address. Show it without the netmask or range
// that Windows adds. Lockdown lists stay as they are.
func (r firewallRule) host() string {
	if strings.Contains(r.Remote, ",") {
		return r.Remote
	}
	return normalizedList(r.Remote, true)
}
func (r firewallRule) heading() string {
	if r.Managed {
		if r.RemotePorts != "" && r.RemotePorts != "*" {
			return r.program() + "  ·  " + targetText(r.host(), uint16(mustPort(r.RemotePorts)))
		}
		if r.Remote != "" && r.Remote != "*" {
			return r.program() + "  ·  " + r.host()
		}
		return r.program() + "  ·  All destinations"
	}
	if r.Display != "" {
		return r.Display
	}
	if r.Name == "" {
		return "Unnamed rule"
	}
	return safeString(r.Name)
}
func mustPort(s string) int { n, _ := strconv.Atoi(s); return n }
func (r firewallRule) ports() string {
	if r.Protocol == 1 || r.Protocol == 58 {
		return "ICMP  " + anyValue(r.ICMP)
	}
	if r.Protocol != 6 && r.Protocol != 17 {
		return "Any port"
	}
	l, h := anyValue(r.LocalPorts), anyValue(r.RemotePorts)
	if l == "Any" && h == "Any" {
		return "Any port"
	}
	if h == "Any" {
		return "Local  " + l
	}
	if l == "Any" {
		return "Remote  " + h
	}
	return l + " → " + h
}
func (r firewallRule) description() string {
	var b strings.Builder
	if r.Display != "" {
		b.WriteString(r.Display + "\n")
	}
	fmt.Fprintf(&b, "%s\n%s    ·    %s    ·    %s    ·    %s\n\n", safeString(r.Name), r.dir(), r.action(), r.state(), profiles(r.Profiles))
	if r.Managed {
		b.WriteString("Portlight outbound block\n")
	} else if r.caution() {
		b.WriteString("Possible system, service or grouped rule. Changes may disrupt Windows features.\n")
	}
	fmt.Fprintf(&b, "Program    %s\n", anyValue(safeString(r.Path)))
	for _, kv := range [][2]string{{"Package", r.Package}, {"Service", r.Service}, {"Group", r.Group}, {"Interfaces", r.Interfaces}} {
		if kv[1] != "" {
			fmt.Fprintf(&b, "%s    %s\n", kv[0], safeString(kv[1]))
		}
	}
	fmt.Fprintf(&b, "Protocol    %s\nLocal    %s\nRemote    %s\n", protocol(r.Protocol), anyValue(r.Local), anyValue(r.Remote))
	if r.Protocol == 6 || r.Protocol == 17 {
		fmt.Fprintf(&b, "Local ports    %s\nRemote ports    %s\n", anyValue(r.LocalPorts), anyValue(r.RemotePorts))
	}
	if r.ICMP != "" {
		fmt.Fprintf(&b, "ICMP types and codes    %s\n", r.ICMP)
	}
	if r.Description != "" {
		fmt.Fprintf(&b, "\n%s", safeString(r.Description))
	}
	return b.String()
}
func buildCatalog(rows []firewallRule) []item {
	out := make([]item, 0, len(rows))
	byName, byID := map[string]int{}, map[string]int{}
	for _, r := range rows {
		id := r.fingerprint()
		byName[strings.ToLower(r.Name)]++
		byID[id]++
		t := strings.ToLower(r.description() + " " + r.heading() + " " + r.ports() + " " + r.program() + " " + number(r.Protocol))
		out = append(out, item{firewallRule: r, id: id, terms: t})
	}
	for i := range out {
		v := &out[i]
		v.sameName = byName[strings.ToLower(v.Name)]
		v.identical = byID[v.id]
	}
	sort.SliceStable(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if x.Managed != y.Managed {
			return x.Managed
		}
		if x.Name == y.Name {
			return x.id < y.id
		}
		return strings.ToLower(x.heading()) < strings.ToLower(y.heading())
	})
	return out
}
func portMatch(value string, n int) bool {
	for _, part := range strings.Split(value, ",") {
		a, b, rng := strings.Cut(strings.TrimSpace(part), "-")
		start, e := strconv.Atoi(a)
		if e != nil {
			continue
		}
		if start == n {
			return true
		}
		if rng {
			if end, e := strconv.Atoi(b); e == nil && n > start && n <= end {
				return true
			}
		}
	}
	return false
}
func ipMatch(value string, ip netip.Addr) bool {
	for _, part := range strings.Split(value, ",") {
		p := strings.TrimSpace(part)
		if x, err := netip.ParseAddr(p); err == nil && x == ip {
			return true
		}
		if x, err := netip.ParsePrefix(p); err == nil && x.Contains(ip) {
			return true
		}
		if a, b, ok := strings.Cut(p, "/"); ok && ip.Is4() {
			start, e := netip.ParseAddr(a)
			mask, f := netip.ParseAddr(b)
			if e == nil && f == nil && start.Is4() && mask.Is4() {
				x, y, z := start.As4(), mask.As4(), ip.As4()
				ok := true
				for i := range x {
					if x[i]&y[i] != z[i]&y[i] {
						ok = false
					}
				}
				if ok {
					return true
				}
			}
		}
		if a, b, ok := strings.Cut(p, "-"); ok {
			l, e := netip.ParseAddr(a)
			h, f := netip.ParseAddr(b)
			if e == nil && f == nil && l.BitLen() == ip.BitLen() && h.BitLen() == ip.BitLen() && l.Compare(ip) <= 0 && h.Compare(ip) >= 0 {
				return true
			}
		}
	}
	return false
}
func (i item) matches(query string) bool {
	for _, q := range strings.Fields(strings.ToLower(query)) {
		if ap, err := netip.ParseAddrPort(q); err == nil {
			if !ipMatch(i.Remote, ap.Addr()) || !portMatch(i.RemotePorts, int(ap.Port())) {
				return false
			}
			continue
		}
		if addr, err := netip.ParseAddr(q); err == nil {
			if !ipMatch(i.Local, addr) && !ipMatch(i.Remote, addr) {
				return false
			}
			continue
		}
		num, isPort := strings.CutPrefix(q, "port:")
		if n, err := strconv.Atoi(num); err == nil && n > 0 && n <= 65535 {
			if portMatch(i.LocalPorts, n) || portMatch(i.RemotePorts, n) {
				continue
			}
			if isPort {
				return false
			}
		}
		if !strings.Contains(i.terms, q) {
			return false
		}
	}
	return true
}
func inventory(s snapshot, f filters, query string) []entry {
	var out []entry
	for i := range s.Policy.Catalog {
		v := &s.Policy.Catalog[i]
		if !f.accepts(v.firewallRule) || !v.matches(query) {
			continue
		}
		dest := v.Remote
		tcp := uint16(0)
		if v.Managed {
			dest = v.host()
			if v.Protocol == 6 {
				tcp = uint16(mustPort(v.RemotePorts))
				dest = targetText(dest, tcp)
			}
		}
		if dest == "" || dest == "*" {
			dest = "All destinations"
		}
		out = append(out, entry{id: v.id, app: v.program(), path: v.Path, middle: dest, detail: v.dir(), tail: v.state(), fw: v, tcp: tcp})
	}
	return out
}
func (r firewallRule) canChange() bool {
	return !lockName(r.Name) && r.Name != "" && safeString(r.Name) == r.Name && r.Enabled != -999 && r.Direction != -999 && r.Action != -999 && r.Protocol != -999 && r.Profiles != -999
}
func plain(s string) bool {
	return s != "" && len(s) <= 1024 && strings.TrimSpace(s) == s && safeString(s) == s && strings.IndexFunc(s, unicode.IsControl) == -1
}

// Many built-in rules use an indirect string of the form
// @FirewallAPI.dll,-12345. Restrict resource lookup to this single known
// Windows image. No DLL path is ever taken from a firewall rule.
func firewallResourceID(s string) int {
	file, id, ok := strings.Cut(strings.ToLower(s), ",-")
	if !ok {
		return 0
	}
	switch file {
	case "@firewallapi.dll", "@%systemroot%\\system32\\firewallapi.dll", "@%windir%\\system32\\firewallapi.dll":
	default:
		return 0
	}
	n, err := strconv.ParseUint(id, 10, 16)
	if err != nil {
		return 0
	}
	return int(n)
}
