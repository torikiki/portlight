package main

// Double-buffered Win32 GDI rendering. All coordinates in the view use
// logical pixels, scaled for system DPI and the available work area.
import (
	"unsafe"
)

var (
	gdi        = systemDLL("gdi32.dll")
	createFont = gdi.NewProc("CreateFontW")
	setText    = gdi.NewProc("SetTextColor")
	selectObj  = gdi.NewProc("SelectObject")
	del        = gdi.NewProc("DeleteObject")
	fillRect   = user.NewProc("FillRect")
	drawText   = user.NewProc("DrawTextW")
	lineTo     = gdi.NewProc("LineTo")
	moveTo     = gdi.NewProc("MoveToEx")
	dcColor    = gdi.NewProc("SetDCBrushColor")
	invalidate = user.NewProc("InvalidateRect")
)

type rect struct{ L, T, R, B int32 }
type paintStruct struct {
	DC              uintptr
	Erase           int32
	Area            rect
	Restore, Update int32
	Reserved        [32]byte
}

func rgb(hex int) uintptr { return uintptr(hex&255)<<16 | uintptr(hex&0xff00) | uintptr(hex>>16) }

type surface struct {
	plus      bool
	dc, brush uintptr
	scale     float64
	fonts     map[int]uintptr
}

func (s *surface) px(n int) int { return int(float64(n)*s.scale + 0.5) }
func (s *surface) dp(n int) int { return int(float64(n) / s.scale) }
func (s *surface) coords(x, y, w, h int) rect {
	return rect{int32(s.px(x)), int32(s.px(y)), int32(s.px(x + w)), int32(s.px(y + h))}
}
func (s *surface) fill(x, y, w, h, color int) {
	if w <= 0 || h <= 0 {
		return
	}
	rc := s.coords(x, y, w, h)
	dcColor.Call(s.dc, rgb(color))
	fillRect.Call(s.dc, uintptr(unsafe.Pointer(&rc)), s.brush)
}
func (s *surface) label(x, y, w, h, size, color int, bold, center bool, t string) {
	if w <= 0 || t == "" {
		return
	}
	rc := s.coords(x, y, w, h)
	k := size
	weight := 400
	if bold {
		k = -k
		weight = 600
	}
	f := s.fonts[k]
	if f == 0 {
		f, _, _ = createFont.Call(uintptr(-s.px(size)), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(wide("Segoe UI"))))
		s.fonts[k] = f
	}
	selectObj.Call(s.dc, f)
	setText.Call(s.dc, rgb(color))
	flags := uintptr(0x20 | 0x4 | 0x800 | 0x8000)
	if center {
		flags |= 1
	}
	drawText.Call(s.dc, uintptr(unsafe.Pointer(wide(safeString(t)))), ^uintptr(0), uintptr(unsafe.Pointer(&rc)), flags)
}
func (s *surface) line(points []point, color, width int) {
	if len(points) < 2 {
		return
	}
	if s.stroke(points, color, width) {
		return
	}
	pen, _, _ := gdi.NewProc("CreatePen").Call(0, uintptr(s.px(width)), rgb(color))
	prev, _, _ := selectObj.Call(s.dc, pen)
	for i, p := range points {
		x, y := uintptr(s.px(p.x)), uintptr(s.px(p.y))
		if i == 0 {
			moveTo.Call(s.dc, x, y, 0)
		} else {
			lineTo.Call(s.dc, x, y)
		}
	}
	selectObj.Call(s.dc, prev)
	del.Call(pen)
}
func (s *surface) done() {
	for _, f := range s.fonts {
		del.Call(f)
	}
}
func (win *window) paint() {
	var ps paintStruct
	h := win.handle
	target, _, _ := user.NewProc("BeginPaint").Call(h, uintptr(unsafe.Pointer(&ps)))
	defer user.NewProc("EndPaint").Call(h, uintptr(unsafe.Pointer(&ps)))
	var r rect
	user.NewProc("GetClientRect").Call(h, uintptr(unsafe.Pointer(&r)))
	if r.R < 2 || r.B < 2 {
		return
	}
	dc, _, _ := gdi.NewProc("CreateCompatibleDC").Call(target)
	bm, _, _ := gdi.NewProc("CreateCompatibleBitmap").Call(target, uintptr(r.R), uintptr(r.B))
	if dc == 0 || bm == 0 {
		if bm != 0 {
			del.Call(bm)
		}
		if dc != 0 {
			gdi.NewProc("DeleteDC").Call(dc)
		}
		return
	}
	old, _, _ := selectObj.Call(dc, bm)
	win.canvas.dc = dc
	gdi.NewProc("SetBkMode").Call(dc, 1)
	win.canvas.brush, _, _ = gdi.NewProc("GetStockObject").Call(18)
	win.panel.width = win.canvas.dp(int(r.R))
	win.panel.height = win.canvas.dp(int(r.B))
	win.panel.draw(&win.canvas)
	gdi.NewProc("BitBlt").Call(target, 0, 0, uintptr(r.R), uintptr(r.B), dc, 0, 0, 0xCC0020)
	selectObj.Call(dc, old)
	del.Call(bm)
	gdi.NewProc("DeleteDC").Call(dc)
}

func showWindow(w uintptr) {
	user.NewProc("ShowWindow").Call(w, 9)
	user.NewProc("SetForegroundWindow").Call(w)
}
func (w *window) redraw() { invalidate.Call(w.handle, 0, 0) }
func cursor(interactive bool) {
	id := uintptr(32512)
	if interactive {
		id = 32649
	}
	cur, _, _ := user.NewProc("LoadCursorW").Call(0, id)
	user.NewProc("SetCursor").Call(cur)
}
func bootScale() (scale float64, work rect) {
	user.NewProc("SystemParametersInfoW").Call(48, 0, uintptr(unsafe.Pointer(&work)), 0)
	if work.R <= work.L || work.B <= work.T {
		work = rect{0, 0, 1280, 720}
	}
	dpi, _, _ := user.NewProc("GetDpiForSystem").Call()
	scale = max(1, float64(dpi)/96)
	scale = min(scale, float64(work.R-work.L-40)/930, float64(work.B-work.T-82)/560)
	return max(.55, scale), work
}
