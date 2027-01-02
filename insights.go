package main

import (
	"context"
	_ "embed"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// IPtoASN range starts followed by a 32-bit index into networks.tsv.
//
//go:embed resources/ipv4.bin
var ipv4 string

//go:embed resources/ipv6.bin
var ipv6 string

//go:embed resources/networks.tsv
var networks string

//go:embed resources/flags.bin
var flags string

const flagSize = 32*24*4 + 2

func flagPixels(cc string) string {
	if len(cc) != 2 {
		return ""
	}
	i := sort.Search(len(flags)/flagSize, func(i int) bool { return flags[i*flagSize:i*flagSize+2] >= cc }) * flagSize
	if i >= len(flags) || flags[i:i+2] != cc {
		return ""
	}
	return flags[i+2 : i+flagSize]
}

var names = sync.OnceValue(func() []string { return strings.Split(networks, "\n") })

type owner struct{ ASN, CC, Name string }

func (o owner) short() string {
	a, b, ok := strings.Cut(o.Name, " - ")
	if ok && b != "" && len(a) < 32 {
		return b
	}
	return o.Name
}
func (o owner) full() string {
	if o.ASN == "" {
		return ""
	}
	return "AS" + o.ASN + "  ·  " + o.CC + "  ·  " + o.Name
}
func lookup(ip string) owner {
	a, err := netip.ParseAddr(ip)
	if err != nil || scope(a) != "External" {
		return owner{}
	}
	a = a.Unmap()
	table, stride := ipv6, 20
	if a.Is4() {
		table, stride = ipv4, 8
	}
	key := string(a.AsSlice())
	pos := sort.Search(len(table)/stride, func(i int) bool { return table[i*stride:(i+1)*stride-4] > key }) * stride
	if pos == 0 {
		return owner{}
	}
	id := binary.LittleEndian.Uint32([]byte(table[pos-4 : pos]))
	if id == 0 || int(id) >= len(names()) {
		return owner{}
	}
	s := strings.SplitN(names()[id], "\t", 3)
	if len(s) != 3 {
		return owner{}
	}
	return owner{s[0], s[1], safeString(s[2])}
}

type signature struct{ Status, Publisher string }

func (v signature) summary() string {
	if v.Publisher != "" {
		return v.Status + "  ·  " + v.Publisher
	}
	return v.Status
}

type facts struct {
	Sign     map[string]signature
	Services map[uint32]string
	Hosts    map[string]string
	DNS      bool
	Meter    bool
	Rates    map[endpoint]rate
	First    map[string]int64
	Since    map[endpoint]int64
}

func appGroupKey(e endpoint) string {
	if e.Path != "" {
		return strings.ToLower(e.Path)
	}
	return "pid-" + number(int(e.PID))
}

// The app name is a label. Without a path it depends on a process list hint.
func socketKey(e endpoint) endpoint { e.App = ""; e.State = ""; e.Direction = 0; return e }

// Windows only reports the initiator of an established session. Once the owning
// process exits, its path is unavailable or belongs to the next process with
// that PID. Carry both from the previous sample while the session closes.
func keepClosing(previous, rows []endpoint) {
	known := map[connectionRequest]endpoint{}
	for _, e := range previous {
		if e.Remote != "" {
			known[requestFor("", e)] = e
		}
	}
	for i := range rows {
		e := &rows[i]
		if e.State != "Closing" {
			continue
		}
		old, ok := known[requestFor("", *e)]
		if !ok {
			continue
		}
		e.App, e.Path = old.App, old.Path
		if e.direction() == 3 {
			e.Direction = old.Direction
		}
	}
}
func (m *monitor) remember(rows, missing []endpoint) {
	if m.firstSeen == nil {
		m.firstSeen = map[string]int64{}
	}
	now := make(map[endpoint]int64, len(rows))
	active := map[string]int64{}
	for _, e := range rows {
		key := socketKey(e)
		at := m.Since[key]
		if at == 0 {
			at = m.Now
		}
		now[key] = at
		k := appGroupKey(e)
		if e.Remote == "" || e.Scope == "Loopback" {
			continue
		}
		if e.Path != "" {
			if m.firstSeen[k] == 0 {
				m.firstSeen[k] = m.Now
			}
			at = m.firstSeen[k]
		}
		if active[k] == 0 || active[k] > at {
			active[k] = at
		}
	}
	for _, e := range missing {
		key := socketKey(e)
		now[key] = m.Since[key]
	}
	m.First = active
	m.Since = now
}
func (f facts) verify(path string) signature {
	if path == "" {
		return signature{Status: "No path"}
	}
	if v, ok := f.Sign[path]; ok {
		return v
	}
	return signature{Status: "Checking…"}
}
func (f facts) speed(e entry) (rate, int) {
	var r rate
	n := 0
	for _, row := range e.rows {
		if v, ok := f.Rates[socketKey(row)]; ok {
			r.Down += v.Down
			r.Up += v.Up
			n++
		}
	}
	return r, n
}
func (f facts) providers(e entry) string {
	seen := map[uint32]bool{}
	var parts []string
	for _, row := range e.rows {
		if s := f.Services[row.PID]; s != "" && !seen[row.PID] {
			seen[row.PID] = true
			parts = append(parts, fmt.Sprintf("PID %d · %s", row.PID, s))
		}
	}
	return strings.Join(parts, "  /  ")
}
func (f facts) firstTime(e entry, tab int) int64 {
	if len(e.rows) == 0 || tab == 2 || tab == 3 {
		return 0
	}
	at := f.Since[socketKey(e.rows[0])]
	if tab == 1 {
		for _, r := range e.rows[1:] {
			if t := f.Since[socketKey(r)]; t > 0 && (at == 0 || t < at) {
				at = t
			}
		}
	}
	if tab == 0 {
		at = f.First[e.id]
	}
	return at
}
func (f facts) first(e entry, tab int) string {
	at := f.firstTime(e, tab)
	if at == 0 {
		return ""
	}
	return time.Unix(at, 0).Format("15:04:05")
}
func (f facts) host(ip string) string {
	if v := f.Hosts[ip]; v != "" {
		return v
	}
	if !f.DNS {
		return "DNS off"
	}
	if len(f.Hosts) >= 4096 {
		return "DNS limit reached"
	}
	if lookup(ip).ASN == "" {
		return "—"
	}
	return "Resolving…"
}
func (f facts) terms(e endpoint, historical bool) string {
	svc := ""
	if !historical {
		svc = f.Services[e.PID]
	}
	return svc + " " + f.verify(e.Path).summary() + " " + lookup(e.Remote).full() + " " + f.Hosts[e.Remote]
}
func reverse(ctx context.Context, ip string) string {
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	hosts, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(hosts) == 0 {
		return "No PTR result"
	}
	s := strings.TrimSuffix(hosts[0], ".")
	if len(s) > 253 || s == "" || strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") != "" {
		return "No PTR result"
	}
	return s
}

// Each worker generation has its own context. Never enqueue local or
// unassigned ranges, and discard results after the user switches DNS off.
func (s *service) toggleDNS(on bool) {
	s.Lock()
	defer s.Unlock()
	if s.cancelDNS != nil {
		s.cancelDNS()
		s.cancelDNS = nil
	}
	s.DNS = on
	s.Hosts = nil
	if !on {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancelDNS = cancel
	go s.resolve(ctx)
}
func (s *service) resolve(ctx context.Context) {
	cache := map[string]string{}
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		s.Lock()
		live := s.Live
		events := s.Events
		s.Unlock()
		next := ""
		pick := func(e endpoint) bool {
			if e.Scope == "External" && cache[e.Remote] == "" && lookup(e.Remote).ASN != "" {
				next = e.Remote
				return true
			}
			return false
		}
		for _, e := range live {
			if pick(e) {
				break
			}
		}
		if next == "" {
			for i := len(events) - 1; i >= 0; i-- {
				if pick(events[i].endpoint) {
					break
				}
			}
		}
		if next == "" {
			continue
		}
		if ctx.Err() != nil {
			return
		}
		cache[next] = reverse(ctx, next)
		s.Lock()
		if ctx.Err() == nil {
			s.Hosts = cloneMap(cache)
		}
		s.Unlock()
		if len(cache) >= 4096 {
			return
		}
	}
}
func cloneMap[K comparable, V any](m map[K]V) map[K]V {
	c := make(map[K]V, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

type sampler struct {
	last time.Time
	prev map[endpoint]traffic
}

func (s *sampler) rates(now time.Time, counts map[endpoint]traffic) map[endpoint]rate {
	out := map[endpoint]rate{}
	dt := now.Sub(s.last).Seconds()
	if dt > 0 && !s.last.IsZero() {
		for k, v := range counts {
			if old, ok := s.prev[k]; ok && v.Down >= old.Down && v.Up >= old.Up {
				out[k] = rate{int64(float64(v.Down-old.Down) / dt), int64(float64(v.Up-old.Up) / dt)}
			}
		}
	}
	s.prev = counts
	s.last = now
	return out
}

func (p *panel) orderApps() {
	if p.ask || p.tab != 0 || p.order == 0 || !p.snap.Meter {
		return
	}
	scores := map[string]int64{}
	for _, e := range p.rows {
		v, n := p.snap.speed(e)
		amount := v.Up
		if p.order == 2 {
			amount = v.Down
		}
		if n == 0 {
			amount = -1
		}
		scores[e.id] = amount
	}
	sort.SliceStable(p.rows, func(i, j int) bool { return scores[p.rows[i].id] > scores[p.rows[j].id] })
}
func (p *panel) more(e entry) string {
	var b strings.Builder
	s := p.snap
	if len(e.rows) == 0 {
		return ""
	}
	if p.tab == 1 && e.group() {
		fmt.Fprintf(&b, "%s    ·    %s\n%s    ·    %s\n", e.middle, processLabel(e.rows), countNoun(len(e.rows), "connection", "connections"), stateCounts(e.rows))
	}
	fmt.Fprintf(&b, "Embedded signature   %s\n", s.verify(e.path).summary())
	if p.tab == 2 || p.tab == 3 {
		fmt.Fprintf(&b, "Observed   %s    ·    Signature describes the file currently on disk.\n", e.tail)
	} else {
		if at := s.first(e, p.tab); at != "" {
			fmt.Fprintf(&b, "First seen this session   %s\n", at)
		}
		if svc := s.providers(e); svc != "" {
			runes := []rune(svc)
			if len(runes) > 800 {
				svc = string(runes[:800]) + "…"
			}
			fmt.Fprintf(&b, "Hosted services   %s\nMultiple services may share this PID.\n", svc)
		}
		if p.tab != 4 && s.Meter {
			v, n := s.speed(e)
			if n > 0 {
				fmt.Fprintf(&b, "TCP down %s    ·    up %s    ·    %d of %d sampled\n", rateText(v.Down), rateText(v.Up), n, len(e.rows))
			} else {
				fmt.Fprintln(&b, "TCP rate unavailable. Two consecutive samples are required.")
			}
		}
	}
	if e.ip != "" {
		o := lookup(e.ip)
		if o.ASN != "" {
			fmt.Fprintf(&b, "Network   %s\nFlag indicates network registration country.\n", o.full())
			fmt.Fprintf(&b, "Reverse DNS   %s\n", s.host(e.ip))
		}
	}
	b.WriteString("\n")
	return b.String()
}
