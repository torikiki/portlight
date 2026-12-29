package main

// Logical pixels, before Windows DPI scaling. Keep the second line of a
// table cell at the same size as other supporting text.
const (
	metaSize      = 11
	bodySize      = 12
	leadSize      = 13
	sectionSize   = 15
	titleSize     = 21
	cardRadius    = 12
	controlRadius = 7
	rowInset      = 5
	controlHeight = 34
)

const (
	bg           = 0x0d1119
	rail         = 0x121822
	panelBG      = 0x191f2c
	raised       = 0x222b3b
	controlBG    = 0x263143
	hoverBG      = 0x2d3b50
	selectedBG   = 0x173b40
	text         = 0xf3f6fc
	muted        = 0xb1bfd2
	secondary    = 0xcad4e4
	disabled     = 0x98a6bb
	accent       = 0x62e0c3
	download     = 0x8dbaff
	upload       = accent
	ranking      = 0x94b7eb
	unknown      = 0xb8a5f8
	live         = 0x76e3ba
	danger       = 0xffa4ac
	warning      = 0xffcd82
	dangerBG     = 0x40252f
	warningBG    = 0x392f21
	dangerBanner = 0x45232e
)

// Composite in sRGB beforehand. The native GDI fallback, GDI+ and SVG
// previews all take opaque RGB values.
func overlay(base, ink, percent int) int {
	out := 0
	for shift := 0; shift <= 16; shift += 8 {
		channel := ((base>>shift&255)*(100-percent) + (ink>>shift&255)*percent + 50) / 100
		out |= channel << shift
	}
	return out
}

var (
	lineBG  = overlay(panelBG, text, 9)
	grid    = overlay(panelBG, text, 6)
	insetBG = overlay(bg, panelBG, 48)
)

func card(c painter, x, y, w, h int) {
	c.round(x, y, w, h, cardRadius, panelBG, panelBG)
}

func tableRowHeight(h int) int {
	switch {
	case h < 650:
		return 40
	case h < 795:
		return 44
	default:
		return 48
	}
}

func (p *panel) rowBackground(c painter, e entry, y, rh, i int) {
	x := 24 + rowInset
	width := p.width - 2*x
	r := cardRadius - rowInset
	switch {
	case e.id == p.selected:
		c.round(x, y, width, rh-1, r, selectedBG, selectedBG)
		c.round(x+1, y+9, 3, rh-19, 1, accent, accent)
	case p.hover == "row"+e.id:
		c.round(x, y, width, rh-1, r, raised, raised)
	case e.child():
		c.fill(x, y, width, rh-1, insetBG)
	case i != p.offset:
		c.fill(42, y, p.width-84, 1, grid)
	}
}

func cellText(label drawLabel, x, y, width, rh int, a, b string, ink int, bold bool) {
	if b == "" {
		label(x, y, width, rh, bodySize, ink, bold, a)
		return
	}
	label(x, y+rh/2-18, width, 18, bodySize, ink, bold, a)
	label(x, y+rh/2, width, 18, metaSize, muted, false, b)
}

func searchField(c painter, y, w int, focused bool) {
	stroke := overlay(raised, text, 14)
	if focused {
		stroke = accent
	}
	c.round(24, y, w, controlHeight, controlRadius, stroke, stroke)
	c.round(25, y+1, w-2, controlHeight-2, controlRadius-1, panelBG, panelBG)
}

func buttonColors(tone int, active, hover bool) (int, int) {
	if !active {
		return insetBG, disabled
	}
	fill, ink := controlBG, text
	switch tone {
	case accent:
		fill, ink = accent, bg
	case danger:
		fill, ink = dangerBG, danger
	case warning:
		fill, ink = warningBG, warning
	case selectedBG:
		fill, ink = selectedBG, accent
	}
	if hover {
		if ink == bg {
			fill = overlay(fill, 0xffffff, 22)
		} else {
			fill = overlay(fill, ink, 10)
		}
	}
	return fill, ink
}

// Give selected filters a shape cue in addition to their tint.
func selectedMark(c painter, x, y, w int) {
	c.round(x+(w-20)/2, y+controlHeight-5, 20, 2, 1, accent, accent)
}
