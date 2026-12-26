package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"strings"
	"testing"
)

func (c *preview) round(x, y, w, h, r, top, bottom int) {
	fill := fmt.Sprintf("#%06x", top)
	if top != bottom {
		id := fmt.Sprintf("g%d", c.Len())
		fmt.Fprintf(c, "<defs><linearGradient id='%s' x2='0%%' y2='100%%'><stop stop-color='#%06x'/><stop offset='1' stop-color='#%06x'/></linearGradient></defs>", id, top, bottom)
		fill = "url(#" + id + ")"
	}
	fmt.Fprintf(c, "<rect x='%d' y='%d' width='%d' height='%d' rx='%d' fill='%s'/>", x, y, w, h, r, fill)
}
func (c *preview) flag(x, y int, cc string) {
	bits := flagPixels(cc)
	if bits == "" {
		return
	}
	img := image.NewRGBA(image.Rect(0, 0, 32, 24))
	for j := 0; j < 24; j++ {
		for i := 0; i < 32; i++ {
			n := (j*32 + i) * 4
			img.SetRGBA(i, j, color.RGBA{bits[n+2], bits[n+1], bits[n], 255})
		}
	}
	var buf bytes.Buffer
	png.Encode(&buf, img)
	fmt.Fprintf(c, "<image x='%d' y='%d' width='20' height='15' xlink:href='data:image/png;base64,%s'/>", x, y, base64.StdEncoding.EncodeToString(buf.Bytes()))
}
func illustrated() snapshot {
	s := demoSnapshot()
	s.Policy.Rules = nil
	s.Policy.Catalog = nil
	s.facts = facts{Sign: map[string]signature{}, First: map[string]int64{}, Since: map[endpoint]int64{}, Meter: true, DNS: true, Hosts: map[string]string{}, Services: map[uint32]string{}, Rates: map[endpoint]rate{}}
	for i, e := range s.Live {
		if e.Remote == "" {
			continue
		}
		idx := int(e.PID - 2200)
		e.Remote = []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222", "1.0.0.1", "8.8.4.4"}[i%6]
		e.Port = uint16(48000 + i)
		s.Hosts[e.Remote] = []string{"one.one.one.one", "dns.google", "dns9.quad9.net", "resolver1.opendns.com", "one.one.one.one", "dns.google"}[i%6]
		s.Live[i] = e
		s.Sign[e.Path] = signature{"Verified", []string{"Microsoft Corporation", "MetaQuotes Ltd.", "Microsoft Corporation", "Spotify AB", "Microsoft Corporation", "Microsoft Corporation", "Microsoft Corporation", "Microsoft Corporation"}[idx]}
		s.First[appGroupKey(e)] = 1700031120 + int64(idx*143)
		s.Since[socketKey(e)] = 1700032200 + int64(i*9)
		s.Rates[socketKey(e)] = rate{[]int64{33680, 3280, 20200, 36300, 2116, 17200, 921, 0}[idx], []int64{3200, 224, 35000, 1067, 518, 3800, 1560, 0}[idx]}
	}
	for i := range s.Graph {
		x := float64(i)
		s.Graph[i].Down = int64((2.1 + math.Sin(x/4) + math.Abs(math.Sin(x*.48))*.65) * 660000)
		s.Graph[i].Up = int64((.6 + math.Abs(math.Sin(x*.21)) + math.Abs(math.Sin(x*.83))*.9) * 250000)
	}
	return s
}
func TestDesign(t *testing.T) {
	dir := os.Getenv("PORTLIGHT_PREVIEW")
	if dir == "" {
		return
	}
	for _, size := range [][2]int{{1224, 810}, {888, 503}, {1120, 750}} {
		for tab := 0; tab <= 1; tab++ {
			p := panel{width: size[0], height: size[1], snap: illustrated(), tab: tab}
			if tab == 1 {
				p.connections()
			} else {
				p.rows = makeRows(p.snap, tab, "")
			}
			if tab == 0 {
				p.order = 1
				p.orderApps()
			}
			p.selected = p.rows[1].id
			c := &preview{}
			fmt.Fprintf(c, "<svg width='%d' height='%d' xmlns='http://www.w3.org/2000/svg' xmlns:xlink='http://www.w3.org/1999/xlink' font-family='Inter'>", p.width, p.height)
			p.draw(c)
			c.WriteString("</svg>")
			if err := os.WriteFile(fmt.Sprintf("%s/%d-%d.svg", strings.TrimSuffix(dir, "/"), p.width, tab), []byte(c.String()), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}
