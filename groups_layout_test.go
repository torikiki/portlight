package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Sample values for the layout test. No network access or Windows calls.
func groupDemo() snapshot {
	s := illustrated()
	s.Live = nil
	for i, v := range []struct {
		name, ip string
		count    int
	}{
		{"msedge.exe", "1.1.1.1", 8},
		{"msedge.exe", "8.8.8.8", 3},
		{"OneDrive.exe", "13.107.42.12", 4},
		{"Outlook.exe", "40.97.1.5", 1},
		{"Spotify.exe", "9.9.9.9", 2},
		{"terminal64.exe", "203.0.113.8", 3},
	} {
		for j := 0; j < v.count; j++ {
			r := endpoint{Proto: "TCP", State: "Established", PID: uint32(3276 + i*440), App: v.name, Path: "C:\\Demo\\" + v.name, Local: "192.168.1.25", Port: uint16(50110 + i*20 + j), Remote: v.ip, Peer: 443, Scope: "External"}
			if (i == 0 || i == 1) && j >= v.count/2+1 {
				r.PID += 100
			}
			if i == 2 && j == 3 {
				r.State = "Connecting"
			}
			s.Live = append(s.Live, r)
			s.Since[socketKey(r)] = 1700040832 + int64(i*179+j*13)
			if r.State == "Established" {
				s.Rates[socketKey(r)] = rate{int64(56438/(1+i) + 6330*j), int64(5145/(1+i) + 1133*j)}
			}
		}
	}
	s.DNS = false
	return s
}
func TestConnectionLayout(t *testing.T) {
	for _, size := range [][2]int{{888, 503}, {940, 571}, {1040, 720}, {1100, 750}, {1224, 810}, {1300, 910}, {1700, 980}} {
		for _, mode := range []string{"collapsed", "expanded", "individual", "unmetered"} {
			p := panel{tab: 1, width: size[0], height: size[1], snap: groupDemo(), individual: mode == "individual"}
			p.snap.Meter = mode != "unmetered"
			p.connections()
			p.selected = p.rows[1].id
			if mode == "expanded" || mode == "unmetered" {
				p.setOpen(p.selected, true)
				p.connections()
			}
			c := &preview{}
			fmt.Fprintf(c, "<svg width='%d' height='%d' xmlns='http://www.w3.org/2000/svg' xmlns:xlink='http://www.w3.org/1999/xlink' font-family='Inter'>", p.width, p.height)
			p.draw(c)
			c.WriteString("</svg>")
			controls := map[string]bool{}
			for _, b := range p.hits {
				controls[b.action] = true
				if b.x < 0 || b.y < 0 || b.x+b.w > p.width || b.y+b.h > p.height || b != p.at(b.x+b.w/2, b.y+b.h/2) {
					t.Fatalf("%v %s bad hit %+v", size, mode, b)
				}
			}
			if !controls["grouped"] || !controls["individual"] || !controls["endpoint"] || controls["expand"] == p.individual || controls["disconnectGroup"] == p.individual || controls["disconnect"] != p.individual {
				t.Fatalf("%v %s: %v", size, mode, controls)
			}
			if !strings.Contains(c.String(), "21 connections") || strings.Contains(c.String(), "DOWN / UP") != p.snap.Meter {
				t.Fatalf("incorrect summary %v %s", size, mode)
			}
			if dir := os.Getenv("PORTLIGHT_PREVIEW"); dir != "" {
				path := filepath.Join(dir, fmt.Sprintf("groups-%d-%s.svg", p.width, mode))
				if err := os.WriteFile(path, []byte(c.String()), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}
