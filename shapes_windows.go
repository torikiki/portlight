package main

import (
	"math"
	"runtime"
	"unsafe"
)

// Anti-aliased GDI+ primitives share the existing offscreen GDI surface.
// Release the graphics object before switching back to GDI for text.
var (
	plus        = systemDLL("gdiplus.dll")
	startPlus   = plus.NewProc("GdiplusStartup")
	finishPlus  = plus.NewProc("GdiplusShutdown")
	newGraphics = plus.NewProc("GdipCreateFromHDC")
	endGraphics = plus.NewProc("GdipDeleteGraphics")
	smooth      = plus.NewProc("GdipSetSmoothingMode")
	makePath    = plus.NewProc("GdipCreatePath")
	arc         = plus.NewProc("GdipAddPathArcI")
	closePath   = plus.NewProc("GdipClosePathFigure")
	deletePath  = plus.NewProc("GdipDeletePath")
	solid       = plus.NewProc("GdipCreateSolidFill")
	gradient    = plus.NewProc("GdipCreateLineBrushI")
	fillPath    = plus.NewProc("GdipFillPath")
	dropBrush   = plus.NewProc("GdipDeleteBrush")
	newPen      = plus.NewProc("GdipCreatePen1")
	penJoin     = plus.NewProc("GdipSetPenLineJoin")
	dropPen     = plus.NewProc("GdipDeletePen")
	lines       = plus.NewProc("GdipDrawLinesI")
	bitmap      = gdi.NewProc("StretchDIBits")
)

func (s *surface) begin() func() {
	var token uintptr
	var config = struct {
		Version            uint32
		Callback           uintptr
		NoThread, NoCodecs int32
	}{Version: 1, NoCodecs: 1}
	if startPlus.Find() == nil {
		rc, _, _ := startPlus.Call(uintptr(unsafe.Pointer(&token)), uintptr(unsafe.Pointer(&config)), 0)
		if rc == 0 {
			s.plus = true
			return func() { finishPlus.Call(token) }
		}
	}
	return func() {}
}
func (s *surface) graphics() uintptr {
	if !s.plus {
		return 0
	}
	var g uintptr
	rc, _, _ := newGraphics.Call(s.dc, uintptr(unsafe.Pointer(&g)))
	if rc != 0 {
		return 0
	}
	smooth.Call(g, 4)
	return g
}
func (s *surface) round(x, y, w, h, r, top, bottom int) {
	if w <= 0 || h <= 0 {
		return
	}
	g := s.graphics()
	if g == 0 {
		s.fill(x, y, w, h, top)
		return
	}
	defer endGraphics.Call(g)
	var path, brush uintptr
	makePath.Call(0, uintptr(unsafe.Pointer(&path)))
	if path == 0 {
		return
	}
	defer deletePath.Call(path)
	rc := s.coords(x, y, w, h)
	d := min(rc.R-rc.L, rc.B-rc.T, int32(s.px(2*r)))
	for i, p := range [][2]int32{{rc.L, rc.T}, {rc.R - d, rc.T}, {rc.R - d, rc.B - d}, {rc.L, rc.B - d}} {
		arc.Call(path, uintptr(p[0]), uintptr(p[1]), uintptr(d), uintptr(d), uintptr(math.Float32bits(float32(180+i*90))), uintptr(math.Float32bits(90)))
	}
	closePath.Call(path)
	if top != bottom {
		a, b := [2]int32{rc.L, rc.T - 1}, [2]int32{rc.L, rc.B + 1}
		gradient.Call(uintptr(unsafe.Pointer(&a)), uintptr(unsafe.Pointer(&b)), uintptr(0xff000000|top), uintptr(0xff000000|bottom), 3, uintptr(unsafe.Pointer(&brush)))
	}
	if brush == 0 {
		solid.Call(uintptr(0xff000000|top), uintptr(unsafe.Pointer(&brush)))
	}
	if brush != 0 {
		fillPath.Call(g, brush, path)
		dropBrush.Call(brush)
	}
}
func (s *surface) stroke(pts []point, color, width int) bool {
	g := s.graphics()
	if g == 0 {
		return false
	}
	defer endGraphics.Call(g)
	var pen uintptr
	newPen.Call(uintptr(0xff000000|color), uintptr(math.Float32bits(float32(s.scale)*float32(width))), 2, uintptr(unsafe.Pointer(&pen)))
	if pen == 0 {
		return false
	}
	defer dropPen.Call(pen)
	// The default miter join extends far beyond the point of a steep spike.
	penJoin.Call(pen, 2)
	coords := make([][2]int32, len(pts))
	for i, p := range pts {
		coords[i] = [2]int32{int32(s.px(p.x)), int32(s.px(p.y))}
	}
	lines.Call(g, pen, uintptr(unsafe.Pointer(&coords[0])), uintptr(len(coords)))
	return true
}
func (s *surface) flag(x, y int, cc string) {
	pixels := flagPixels(cc)
	if pixels == "" {
		return
	}
	hdr := [10]int32{40, 32, -24, 32<<16 | 1}
	gdi.NewProc("SetStretchBltMode").Call(s.dc, 4)
	bitmap.Call(s.dc, uintptr(s.px(x)), uintptr(s.px(y)), uintptr(s.px(20)), uintptr(s.px(15)), 0, 0, 32, 24, uintptr(unsafe.Pointer(unsafe.StringData(pixels))), uintptr(unsafe.Pointer(&hdr[0])), 0, 0xcc0020)
	runtime.KeepAlive(pixels)
}
