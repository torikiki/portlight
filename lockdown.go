package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	inbound    = 1
	outbound   = 2
	both       = 3
	dashboard  = 6
	lockdown   = 7
	lockPrefix = "Portlight - Network lockdown - "
	lockMarker = "Portlight network lockdown v1 / "
)

var directionNames = []string{"All", "Incoming", "Outgoing", "Unknown"}
var lockModes = []string{"", "Incoming", "Outgoing", "Both directions"}
var durations = []int{5, 15, 30, 60, 0}

type lockPlan struct {
	Mode    int
	LAN     bool // Include the LAN in the block
	Minutes int
}

const (
	blockAllIn  = "blockAllIn"
	blockAllOut = "blockAllOut"
)

// A shortcut prepares a fresh review, never a request for elevation. In
// particular, do not inherit an earlier "Until manually disabled" selection.
func (p *panel) prepareBlockAll(action string) bool {
	if p.ask || p.waiting || p.hasLock() || p.edit != nil {
		return false
	}
	var mode int
	switch action {
	case blockAllIn:
		mode = inbound
	case blockAllOut:
		mode = outbound
	default:
		return false
	}
	p.plan = lockPlan{Mode: mode, LAN: true, Minutes: 5}
	return true
}

func (l lockPlan) valid() bool {
	return l.Mode >= 1 && l.Mode <= both && slices.Contains(durations, l.Minutes)
}
func (l lockPlan) scope() string {
	if l.LAN {
		return "Everything"
	}
	return "Internet only"
}

// Keep the stored "Everything" marker compatible with 2.5.
func (l lockPlan) scopeLabel() string {
	if l.LAN {
		return "Internet + LAN"
	}
	return l.scope()
}
func (l lockPlan) explanation() string {
	switch l.Mode {
	case inbound:
		return "Blocks connections started by other devices. Replies to your requests can still arrive."
	case outbound:
		return "Blocks connections started by this PC, including web browsing and app updates."
	default:
		return "Blocks connections started by this PC and by other devices."
	}
}
func (l lockPlan) duration() string {
	if l.Minutes == 0 {
		return "Until manually disabled"
	}
	return number(l.Minutes) + " min"
}
func (l lockPlan) prompt() string {
	details := "Private and link-local addresses remain reachable under your existing rules. Publicly addressed LAN devices may be blocked. Private proxies and VPNs may still provide access."
	if l.LAN {
		details = "Includes local network devices, network shares and printers. Local loopback is excluded."
	}
	expiry := "The block ends when the timer expires or you quit Portlight."
	if l.Minutes == 0 {
		expiry = "This survives quitting and restarting Windows. Use Lockdown > Restore connectivity to remove the dedicated rules."
	}
	return fmt.Sprintf("Block network connections for the entire PC?\n\n%s   /   %s   /   %s\n\n%s\n\nCovers all apps and users, including services. This can interrupt remote access, trading, calls and downloads. Use only at the local PC.\n\n%s\n\n%s\n\nApply this block?", lockModes[l.Mode], l.scopeLabel(), l.duration(), l.explanation(), details, expiry)
}

// Keep the scope identical in Windows Firewall and the temporary WFP session.
// Use disjoint remote ranges, excluding RFC1918, shared, link-local, loopback,
// ULA, broadcast and multicast addresses. This is not a routing or VPN test.
const internetRanges = "1.0.0.0-9.255.255.255,11.0.0.0-100.63.255.255,100.128.0.0-126.255.255.255,128.0.0.0-169.253.255.255,169.255.0.0-172.15.255.255,172.32.0.0-192.167.255.255,192.169.0.0-223.255.255.255,::2-fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,fe00::-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff,fec0::-feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"

func (l lockPlan) addresses() string {
	if l.LAN {
		return "*"
	}
	return internetRanges
}
func (l lockPlan) rules() []firewallRule {
	var out []firewallRule
	if !l.valid() || l.Minutes != 0 {
		return nil
	}
	for d := 1; d <= 2; d++ {
		if l.Mode&d != 0 {
			out = append(out, firewallRule{Name: lockPrefix + lockModes[d], Description: lockMarker + l.scope(), Direction: d, Action: 0, Protocol: 256, Profiles: 0x7fffffff, Remote: l.addresses(), Enabled: -1})
		}
	}
	return out
}
func lockName(name string) bool {
	return strings.EqualFold(name, lockPrefix+"Incoming") || strings.EqualFold(name, lockPrefix+"Outgoing")
}
func ownedLock(r firewallRule) bool {
	return (r.Direction == 1 || r.Direction == 2) && r.Name == lockPrefix+lockModes[r.Direction] &&
		(r.Description == lockMarker+"Everything" || r.Description == lockMarker+"Internet only") && r.Protocol == 256 && r.Action == 0 && (r.Path == "" || r.Path == "*") && r.Service == "" && r.Package == ""
}

type lockState struct {
	lockPlan
	Deadline time.Time
	Problem  bool
}

func (s lockState) status() string {
	if s.Problem {
		return "Check lockdown rules"
	}
	if s.Mode == 0 {
		return "Lockdown off"
	}
	t := "Persistent"
	if !s.Deadline.IsZero() {
		sec := max(0, int(time.Until(s.Deadline).Seconds()))
		t = fmt.Sprintf("%02d:%02d", sec/60, sec%60)
	}
	return lockModes[s.Mode] + "  ·  " + s.scopeLabel() + "  ·  " + t
}
func savedLock(list []item) lockState {
	var s lockState
	for _, v := range list {
		r := v.firewallRule
		if !lockName(r.Name) {
			continue
		}
		lan := r.Description == lockMarker+"Everything"
		if !ownedLock(r) || s.Mode&r.Direction != 0 || s.Mode != 0 && lan != s.LAN || r.Enabled != -1 || r.Profiles != 0x7fffffff && r.Profiles != 7 || !matchesScope(r.Remote, lan) {
			s.Problem = true
		}
		if ownedLock(r) {
			s.Mode |= r.Direction
			s.LAN = lan
		}
	}
	return s
}
func matchesScope(remote string, lan bool) bool {
	if lan {
		return remote == "*"
	}
	a := strings.Split(remote, ",")
	b := strings.Split(internetRanges, ",")
	if len(a) != len(b) {
		return false
	}
	set := map[[2]netip.Addr]bool{}
	for _, v := range append(b, a...) {
		start, end, _ := strings.Cut(strings.TrimSpace(v), "-")
		x, e1 := netip.ParseAddr(start)
		y, e2 := netip.ParseAddr(end)
		if e1 != nil || e2 != nil {
			return false
		}
		k := [2]netip.Addr{x, y}
		if set[k] {
			delete(set, k)
		} else {
			set[k] = true
		}
	}
	return len(set) == 0
}

func checkOwned(list []firewallRule) error {
	seen := map[string]bool{}
	for _, r := range list {
		if !ownedLock(r) || seen[r.Name] {
			return fmt.Errorf("Changed or duplicate lockdown name. Review Windows Firewall.")
		}
		seen[r.Name] = true
	}
	return nil
}

// Windows Firewall automation does not provide batch transactions. On error
// remove only the rules successfully added by this attempt, after a fresh read.
func installVerified(l lockPlan, add func(firewallRule) error, read func() ([]firewallRule, error), remove func(firewallRule) error) (err error) {
	wanted := l.rules()
	if len(wanted) == 0 {
		return fmt.Errorf("Invalid persistent block")
	}
	added := map[string]bool{}
	defer func() {
		if err == nil || len(added) == 0 {
			return
		}
		rules, e := read()
		if e != nil || checkOwned(rules) != nil {
			err = fmt.Errorf("%w. Verify remaining rules manually", err)
			return
		}
		for _, r := range rules {
			if added[r.Name] && r.Description == lockMarker+l.scope() {
				if e := remove(r); e != nil {
					err = fmt.Errorf("%w. Cleanup failed: %v", err, e)
				}
			}
		}
	}()
	for _, r := range wanted {
		if err = add(r); err != nil {
			return err
		}
		added[r.Name] = true
	}
	rows, e := read()
	if e != nil {
		return e
	}
	state := savedLock(buildCatalog(rows))
	if state.Problem || state.lockPlan != l {
		return fmt.Errorf("Could not verify lockdown rules")
	}
	return nil
}
