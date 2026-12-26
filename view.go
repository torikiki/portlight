package main

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var tabs = []string{"Apps", "Connections", "New apps", "History", "Sockets", "Rules"}

type entry struct {
	groupID                                 string
	fw                                      *item
	id, app, path, middle, detail, tail, ip string
	rows                                    []endpoint
	tcp                                     uint16
}

func number(n int) string { return strconv.Itoa(n) }
func pair(e endpoint) string {
	ip, port := e.Remote, e.Peer
	if ip == "" {
		ip, port = e.Local, e.Port
	}
	return net.JoinHostPort(ip, number(int(port)))
}
func makeRows(s snapshot, tab int, search string) []entry {
	var out []entry
	search = strings.ToLower(search)
	// For PID queries and complete endpoints avoid partial matches such
	// as including PID 1234 in a group filtered to PID 123.
	var exactPID uint64
	var exactEndpoint bool
	if tab == 1 {
		if pid, found := strings.CutPrefix(strings.TrimSpace(search), "pid "); found {
			if n, err := strconv.ParseUint(pid, 10, 32); err == nil {
				exactPID = n
			}
		}
		if _, err := netip.ParseAddrPort(strings.TrimSpace(search)); err == nil {
			exactEndpoint = true
		}
	}
	match := func(str string) bool { return search == "" || strings.Contains(strings.ToLower(str), search) }
	if tab == 5 {
		return inventory(s, filters{}, search)
	}
	groups := map[string]int{}
	matched := map[string]bool{}
	add := func(e endpoint, at int64) {
		if (tab == 4) != (e.Remote == "") || (tab == 0 && e.Scope == "Loopback") {
			return
		}
		k := appGroupKey(e)
		if search != "" {
			hit := match(e.App + " " + e.Path + " " + e.Local + " " + pair(e) + " " + e.Proto + " PID " + number(int(e.PID)) + " " + e.Scope + " " + e.State + " " + s.terms(e, at != 0))
			switch {
			case exactPID != 0:
				hit = uint64(e.PID) == exactPID
			case exactEndpoint:
				addr := strings.TrimSpace(search)
				hit = addr == pair(e) || addr == targetText(e.Local, e.Port)
			case tab == 1 && !hit:
				hit = match(targetText(e.Local, e.Port))
			}
			if tab == 0 {
				matched[k] = matched[k] || hit
			} else if !hit {
				return
			}
		}
		if tab == 0 {
			if i, ok := groups[k]; ok {
				out[i].rows = append(out[i].rows, e)
				return
			}
			groups[k] = len(out)
		} else {
			k += fmt.Sprintf("|%d|%s|%s|%d|%s|%d", e.PID, e.Proto, e.Local, e.Port, pair(e), at)
		}
		row := entry{id: k, app: e.App, path: e.Path, middle: pair(e), detail: e.Proto + "   " + e.State, tail: e.Scope, ip: e.Remote, rows: []endpoint{e}, tcp: e.Peer}
		if at > 0 {
			row.tail = time.Unix(at, 0).Format("15:04:05")
		}
		if tab == 4 {
			row.tail = "PID " + number(int(e.PID))
		}
		out = append(out, row)
	}
	if tab == 2 || tab == 3 {
		list := s.Alerts
		if tab == 3 {
			list = s.Events
		}
		for i := len(list) - 1; i >= 0; i-- {
			add(list[i].endpoint, list[i].At)
		}
	} else {
		for _, e := range s.Live {
			add(e, 0)
		}
		sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].app) < strings.ToLower(out[j].app) })
	}
	if tab == 0 {
		// Keep complete totals when only one destination matches the query.
		if search != "" {
			filtered := out[:0]
			for _, e := range out {
				if matched[e.id] {
					filtered = append(filtered, e)
				}
			}
			out = filtered
		}
		for i := range out {
			a := &out[i]
			ips := map[string]bool{}
			for _, e := range a.rows {
				ips[e.Remote] = true
			}
			a.ip = ""
			a.middle = fmt.Sprintf("%d TCP", len(a.rows))
			a.detail = countNoun(len(ips), "remote IP", "remote IPs")
			a.tail = "No rule"
			if s.Policy.Checked == 0 {
				a.tail = "Unchecked"
			}
			for _, r := range s.Policy.Rules {
				if r.Enabled && r.Path != "" && strings.EqualFold(r.Path, a.path) {
					if r.TCP != 0 {
						if a.tail != "IP block" {
							a.tail = "TCP block"
						}
						continue
					}
					a.tail = "IP block"
					if r.IP == "" {
						a.tail = "App block"
						break
					}
				}
			}
		}
	}
	return out
}
func rateText(n int64) string {
	u := []string{"B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"}
	i := 0
	v := float64(n)
	for v >= 1024 && i < 4 {
		i++
		v /= 1024
	}
	if i == 0 {
		return fmt.Sprintf("%d B/s", n)
	}
	return fmt.Sprintf("%.1f %s", v, u[i])
}
func safeString(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '�'
		}
		return r
	}, s)
}

type attempt struct {
	Path, Target string
	When         time.Time
	Count        int
	Decision     string
}
type requests struct {
	list  []attempt
	index map[string]int
	lost  int
}

func (q *requests) add(a attempt) bool {
	if q.index == nil {
		q.index = map[string]int{}
	}
	if i, ok := q.index[a.Path]; ok {
		item := &q.list[i]
		item.Count++
		item.When = a.When
		item.Target = a.Target
		return false
	}
	if len(q.list) >= 512 {
		q.lost++
		return false
	}
	a.Count = 1
	a.Decision = "Pending"
	q.index[a.Path] = len(q.list)
	q.list = append(q.list, a)
	return true
}
func (q *requests) rows(query string) []entry {
	var out []entry
	for _, stage := range []string{"Pending", "Blocked", "Allowed"} {
		for _, a := range q.list {
			if a.Decision != stage || !strings.Contains(strings.ToLower(a.Path+" "+a.Target), strings.ToLower(query)) {
				continue
			}
			out = append(out, entry{id: a.Path, path: a.Path, app: base(a.Path), middle: a.Target, detail: a.When.Format("15:04:05") + "    ×" + number(a.Count), tail: a.Decision})
		}
	}
	return out
}

// An approval uses the exact application ID returned by Windows.
// Never turn an arbitrary event string into a file-system operation.
func validID(path string) bool {
	p := strings.ToLower(path)
	if !strings.HasPrefix(p, "\\device\\harddiskvolume") || !strings.HasSuffix(p, ".exe") || len(path) > 1024 || safeString(path) != path {
		return false
	}
	v, rest, found := strings.Cut(strings.TrimPrefix(p, "\\device\\harddiskvolume"), "\\")
	if !found || v == "" || strings.Trim(v, "0123456789") != "" {
		return false
	}
	for _, part := range strings.Split(rest, "\\") {
		if part == "" || part == ".." || part == "." || strings.ContainsAny(part, "*?:/") {
			return false
		}
	}
	return true
}

func countNoun(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return number(n) + " " + many
}
