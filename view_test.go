package main

import (
	"fmt"
	"html"
	"math"
	"os"
	"strings"
	"testing"
	"time"
)

func demoSnapshot() snapshot {
	s := snapshot{Policy: policy{Checked: 1}, Notify: true}
	for i, n := range []string{"msedge.exe", "terminal64.exe", "OneDrive.exe", "Spotify.exe", "Outlook.exe", "Code.exe", "Teams.exe", "OneNote.exe"} {
		for j := 0; j < []int{26, 12, 6, 5, 4, 3, 2, 1}[i]; j++ {
			e := endpoint{App: n, Path: "C:\\Demo\\" + n, Local: "192.168.1.1", Port: uint16(47000 + j), Remote: fmt.Sprintf("203.0.113.%d", i*12+j/3+1), Peer: 443, Proto: "TCP", State: "Established", PID: uint32(2200 + i), Scope: "External"}
			s.Live = append(s.Live, e)
			s.Events = append(s.Events, record{e, 1700000000})
		}
	}
	s.Alerts = s.Events[:2]
	s.Live = append(s.Live, endpoint{App: "System", PID: 4, Local: "0.0.0.0", Port: 123, State: "Bound", Proto: "UDP"})
	for i := 0; i < 60; i++ {
		x := float64(i)
		s.Graph = append(s.Graph, rate{int64(1000000 + math.Sin(x/3)*280000 + math.Abs(math.Sin(x*0.9))*500000 + math.Pow(math.Cos(x/5), 18)*1300000), int64(140000 + math.Abs(390000*math.Sin(x/7)+210000*math.Sin(x)))})
	}
	s.Policy.Rules = []rule{{s.Live[0].Path, "", true, 0}}
	s.Policy.Catalog = buildCatalog([]firewallRule{{Name: s.Policy.Rules[0].key(), Path: s.Live[0].Path, Direction: 2, Action: 0, Enabled: -1, Protocol: 256, Profiles: 7, Managed: true}})
	return s
}
func TestNativeTabs(t *testing.T) {
	s := demoSnapshot()
	for i, want := range []int{8, 59, 2, 59, 1, 1} {
		if got := len(makeRows(s, i, "")); got != want {
			t.Fatalf("tab %d got %d", i, got)
		}
	}
	if len(makeRows(s, 1, "TERMINAL64")) != 12 {
		t.Error("filter by path")
	}
	if got := makeRows(s, 0, "msedge"); len(got) != 1 || got[0].tail != "App block" {
		t.Error("missing block")
	}
	if item := makeRows(s, 5, "")[0]; item.ip != "" || item.middle != "All destinations" {
		t.Error(item)
	}
}
func TestSessionQueue(t *testing.T) {
	var q requests
	a := attempt{Path: "\\device\\harddiskvolume3\\Apps\\Something.exe", Target: "192.0.2.1:443", When: time.Now()}
	if !validID(a.Path) || !q.add(a) || q.add(a) || len(q.list) != 1 || q.list[0].Count != 2 {
		t.Fatal(q)
	}
	for _, id := range []string{"", "system", "\\device\\harddiskvolume\\x.exe", "\\device\\harddiskvolume1\\..\\calc.exe", "\\device\\harddiskvolume1\\bad\u202e.exe", "\\device\\harddiskvolume1\\*.exe"} {
		if validID(id) {
			t.Errorf("accepted %q", id)
		}
	}
	q.list[0].Decision = "Allowed"
	a.Path += ".exe"
	q.add(a)
	if q.rows("")[0].tail != "Pending" || len(q.rows("unspecified")) != 0 {
		t.Error(q.list)
	}
	for i := 0; i < 600; i++ {
		q.add(attempt{Path: number(i)})
	}
	if len(q.list) != 512 || q.lost != 90 {
		t.Error("queue bound")
	}
}

type preview struct{ strings.Builder }

func (c *preview) fill(x, y, w, h, col int) {
	fmt.Fprintf(c, "<rect x='%d' y='%d' width='%d' height='%d' fill='#%06x'/>", x, y, w, h, col)
}
func (c *preview) label(x, y, w, h, size, col int, bold, center bool, t string) {
	anchor := "start"
	if center {
		x += w / 2
		anchor = "middle"
	}
	weight := "400"
	if bold {
		weight = "bold"
	}
	fmt.Fprintf(c, "<text x='%d' y='%d' font-weight='%s' font-size='%d' fill='#%06x' text-anchor='%s'>%s</text>", x, y+h/2+size/3, weight, size, col, anchor, html.EscapeString(t))
}
func (c *preview) line(pts []point, col, width int) {
	fmt.Fprintf(c, "<polyline fill='none' stroke-linejoin='round' stroke='#%06x' stroke-width='%d' points='", col, width)
	for _, p := range pts {
		fmt.Fprintf(c, "%d,%d ", p.x, p.y)
	}
	c.WriteString("'/>")
}
func TestControls(t *testing.T) {
	for _, size := range [][2]int{{888, 503}, {1120, 750}, {1700, 980}} {
		for i := 0; i < 7; i++ {
			p := panel{width: size[0], height: size[1], tab: i, snap: demoSnapshot(), query: ""}
			if i == 1 {
				p.connections()
			} else {
				p.rows = makeRows(p.snap, i, "")
			}
			if i == 6 {
				p.ask = true
				p.pending = 1
				p.remaining = 550 * time.Second
				var q requests
				q.add(attempt{Path: "\\device\\harddiskvolume3\\Apps\\Recorder.exe", Target: "TCP   203.0.113.25:443", When: time.Now()})
				p.rows = q.rows("")
			}
			p.selected = p.rows[0].id
			c := &preview{}
			fmt.Fprintf(c, "<svg width='%d' height='%d' xmlns='http://www.w3.org/2000/svg' font-family='DejaVu Sans'>", p.width, p.height)
			p.draw(c)
			c.WriteString("</svg>")
			for _, b := range p.hits {
				if b.x < 0 || b.y < 0 || b.x+b.w > p.width || b.y+b.h > p.height {
					t.Fatalf("offscreen %+v", b)
				}
				if got := p.at(b.x+b.w/2, b.y+b.h/2); got != b {
					t.Fatalf("%v tab %d: %+v obscured by %+v", size, i, b, got)
				}
			}
			if dir := os.Getenv("PORTLIGHT_PREVIEW"); dir != "" && size[0] == 1120 {
				if err := os.WriteFile(dir+"/view"+number(i)+".svg", []byte(c.String()), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}
