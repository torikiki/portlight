package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Only one property is committed per edit. INetFwRule puts take effect
// immediately. Recreating a complex Windows rule can drop opaque fields.
type editRequest struct{ ID, Field, Value string }
type editField struct {
	key, label, value, hint string
	options                 []string
}
type editor struct {
	rule           item
	fields         []editField
	index          int
	value, problem string
	replace        bool
}

func fieldsFor(r firewallRule) []editField {
	fields := []editField{{"Profiles", "Profiles", profiles(r.Profiles), "Choose where this rule applies.", []string{"All profiles", "Domain", "Private", "Public", "Domain, Private", "Domain, Public", "Private, Public"}}}
	if r.Managed {
		return fields
	}
	fields = append(fields,
		editField{"Action", "Action", r.action(), "Allow or block matching traffic.", []string{"Allow", "Block"}},
		editField{"Direction", "Direction", r.dir(), "Choose which direction this rule covers.", []string{"Inbound", "Outbound"}},
		editField{"RemoteAddresses", "Remote IPs", anyValue(r.Remote), "Use * for any, or a comma-separated list of IPs, CIDR subnets or IP ranges.", nil},
		editField{"LocalAddresses", "Local IPs", anyValue(r.Local), "Use * for any, or a comma-separated list of IPs, CIDR subnets or IP ranges.", nil})
	if r.Protocol == 6 || r.Protocol == 17 {
		fields = append(fields,
			editField{"LocalPorts", "Local ports", anyValue(r.LocalPorts), "Use * for any, or ports and ranges such as 80,443,8000-8100.", nil},
			editField{"RemotePorts", "Remote ports", anyValue(r.RemotePorts), "Use * for any, or ports and ranges such as 80,443,8000-8100.", nil},
			editField{"Protocol", "Protocol", protocol(r.Protocol), "Switch between TCP and UDP while keeping port restrictions.", []string{"TCP", "UDP"}})
	}
	fields = append(fields, editField{"Description", "Description", r.Description, "Enter a short description.", nil})
	if r.Package == "" && r.Service == "" && r.Path != "System" {
		fields = append(fields, editField{"ApplicationName", "Program", anyValue(r.Path), "Enter a full local EXE path. Use * for all programs.", nil})
	}
	return fields
}
func (d *editor) selectField(i int) {
	if i < 0 || i >= len(d.fields) {
		return
	}
	d.index = i
	d.problem = ""
	d.replace = true
	f := d.fields[i]
	d.value = f.value
	if f.value == "Any" && f.key != "Description" {
		d.value = "*"
	}
}
func (d *editor) request() editRequest {
	return editRequest{d.rule.id, d.fields[d.index].key, strings.TrimSpace(d.value)}
}
func (d *editor) typeText(s string) {
	if safeString(s) != s {
		return
	}
	if len(d.fields[d.index].options) != 0 {
		return
	}
	if d.replace {
		d.value = ""
		d.replace = false
	}
	if len(d.value)+len(s) <= 1024 {
		d.value += s
		d.problem = ""
	} else {
		d.problem = "Use at most 1,024 bytes."
	}
}
func validPorts(s string) bool {
	if s == "*" {
		return true
	}
	valid := func(p string) int {
		n, e := strconv.ParseUint(p, 10, 16)
		if e != nil || n == 0 || number(int(n)) != p {
			return 0
		}
		return int(n)
	}
	for _, part := range strings.Split(s, ",") {
		a, b, rng := strings.Cut(part, "-")
		if valid(a) == 0 || rng && valid(b) <= valid(a) {
			return false
		}
	}
	return true
}
func validAddresses(s string) bool {
	if s == "*" {
		return true
	}
	for _, part := range strings.Split(s, ",") {
		if ip, err := netip.ParseAddr(part); err == nil && ip.Zone() == "" && !ip.Is4In6() {
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil && p == p.Masked() && !p.Addr().Is4In6() {
			continue
		}
		if a, b, ok := strings.Cut(part, "-"); ok {
			l, e := netip.ParseAddr(a)
			h, f := netip.ParseAddr(b)
			if e == nil && f == nil && l.Zone() == "" && h.Zone() == "" && l.BitLen() == h.BitLen() && l.Less(h) {
				continue
			}
		}
		return false
	}
	return true
}
func (q editRequest) change(r firewallRule) (property, error) {
	bad := func(reason string) (property, error) { return property{}, errors.New(reason) }
	if !r.canChange() || q.ID != r.fingerprint() {
		return bad("The selected rule changed. Refresh and reselect it.")
	}
	switch q.Field {
	case "Delete":
		if q.Value == "" {
			return property{"Delete", nil}, nil
		}
	case "Enabled":
		if q.Value == "Enable" && r.Enabled == 0 {
			return property{"Enabled", true}, nil
		}
		if q.Value == "Disable" && r.Enabled == -1 {
			return property{"Enabled", false}, nil
		}
	}
	if !plain(q.Value) {
		return bad("Enter a non-empty value without control characters.")
	}
	for _, field := range fieldsFor(r) {
		if field.key != q.Field {
			continue
		}
		v := q.Value
		if field.value == v || field.value == "Any" && v == "*" && field.key != "Description" {
			return bad("Choose a different value.")
		}
		if len(field.options) > 0 {
			found := false
			for _, option := range field.options {
				if option == v {
					found = true
				}
			}
			if !found {
				return bad("Choose one of the listed values.")
			}
		}
		switch q.Field {
		case "Action":
			return property{q.Field, map[string]int{"Allow": 1, "Block": 0}[v]}, nil
		case "Direction":
			return property{q.Field, map[string]int{"Inbound": 1, "Outbound": 2}[v]}, nil
		case "Protocol":
			return property{q.Field, map[string]int{"TCP": 6, "UDP": 17}[v]}, nil
		case "Profiles":
			for _, n := range []int{1, 2, 3, 4, 5, 6, 0x7fffffff} {
				if profiles(n) == v {
					return property{q.Field, n}, nil
				}
			}
			return bad("Unknown profile.")
		case "LocalPorts", "RemotePorts":
			v = strings.ReplaceAll(v, ", ", ",")
			if !validPorts(v) {
				return bad("Use ports from 1 to 65535, ascending ranges, or *.")
			}
		case "LocalAddresses", "RemoteAddresses":
			v = strings.ReplaceAll(v, ", ", ",")
			if !validAddresses(v) {
				return bad("Enter valid IP addresses, network prefixes, ranges, or *.")
			}
		case "ApplicationName":
			if v == "*" {
				v = ""
			} else if (change{Action: "block", Path: v}).valid() != nil {
				return bad("Choose a full local EXE path or *.")
			}
		case "Description":
			if v == marker || strings.HasPrefix(v, "@") {
				return bad("Use a plain description.")
			}
		default:
			return bad("Unsupported change.")
		}
		return property{q.Field, v}, nil
	}
	return bad("Unsupported operation.")
}
func (q editRequest) summary(r firewallRule) string {
	switch q.Field {
	case "Delete":
		return "Permanently delete this rule?"
	case "Enabled":
		return q.Value + " this rule?"
	}
	for _, f := range fieldsFor(r) {
		if f.key == q.Field {
			return fmt.Sprintf("Change %s?\nCurrent    %s\nNew    %s", f.label, safeString(f.value), q.Value)
		}
	}
	return ""
}

func (q editRequest) applied(r firewallRule, p property) bool {
	switch p.k {
	case "Enabled":
		return r.Enabled == 0 && p.v == false || r.Enabled == -1 && p.v == true
	case "Profiles":
		return r.Profiles == p.v || r.Profiles == 7 && p.v == 0x7fffffff
	case "Protocol":
		return r.Protocol == p.v
	case "Action":
		return r.Action == p.v
	case "Direction":
		return r.Direction == p.v
	case "Description":
		return r.Description == p.v
	case "ApplicationName":
		return strings.EqualFold(anyValue(r.Path), anyValue(p.v.(string)))
	case "RemotePorts", "LocalPorts", "RemoteAddresses", "LocalAddresses":
		v := map[string]string{"RemotePorts": r.RemotePorts, "LocalPorts": r.LocalPorts, "RemoteAddresses": r.Remote, "LocalAddresses": r.Local}[p.k]
		addr := strings.HasSuffix(p.k, "Addresses")
		return normalizedList(v, addr) == normalizedList(p.v.(string), addr)
	}
	return false
}

// Compare canonical sets, accepting reordered entries and the forms returned
// by COM: IPv4 netmasks, and a range from an IPv6 address to itself. Report a
// verification failure for unexpected rewrites.
func normalizedList(s string, addresses bool) string {
	if s == "" || s == "*" {
		return "*"
	}
	parts := strings.Split(s, ",")
	for i, v := range parts {
		v = strings.TrimSpace(v)
		if addresses {
			if addr, err := netip.ParseAddr(v); err == nil {
				v = addr.String()
			} else if prefix, err := netip.ParsePrefix(v); err == nil {
				v = prefix.Masked().String()
				if prefix.Bits() == prefix.Addr().BitLen() {
					v = prefix.Addr().String()
				}
			} else if a, m, ok := strings.Cut(v, "/"); ok {
				addr, err := netip.ParseAddr(a)
				mask := net.ParseIP(m).To4()
				if err == nil && addr.Is4() && mask != nil {
					ones, bits := net.IPMask(mask).Size()
					if bits == 32 {
						v = netip.PrefixFrom(addr, ones).Masked().String()
						if ones == 32 {
							v = addr.String()
						}
					}
				}
			} else if a, b, ok := strings.Cut(v, "-"); ok {
				l, e1 := netip.ParseAddr(a)
				r, e2 := netip.ParseAddr(b)
				if e1 == nil && e2 == nil {
					v = l.String() + "-" + r.String()
					if l == r {
						v = l.String()
					}
				}
			}
		}
		parts[i] = v
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}
