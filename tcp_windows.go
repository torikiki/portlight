package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

var (
	readStats = [2]*syscall.LazyProc{iphelper.NewProc("GetPerTcpConnectionEStats"), iphelper.NewProc("GetPerTcp6ConnectionEStats")}
	setStats  = [2]*syscall.LazyProc{iphelper.NewProc("SetPerTcpConnectionEStats"), iphelper.NewProc("SetPerTcp6ConnectionEStats")}
)

func readTCP(e endpoint) (traffic, bool, bool) {
	row, v6, ok := statsRow(e)
	if !ok {
		return traffic{}, false, false
	}
	index := 0
	if v6 {
		index = 1
	}
	get := readStats[index]
	if get.Find() != nil {
		return traffic{}, false, false
	}
	var enabled byte
	// TCP_ESTATS_DATA_ROD_v0 on x64, with DataBytesOut and DataBytesIn
	// at offsets 0 and 16. Never interpret ROD while collection is off.
	var data [12]uint64
	rc, _, _ := get.Call(uintptr(unsafe.Pointer(&row[0])), 1, uintptr(unsafe.Pointer(&enabled)), 0, 1, 0, 0, 0, uintptr(unsafe.Pointer(&data[0])), 0, unsafe.Sizeof(data))
	return traffic{Down: data[2], Up: data[0]}, enabled == 1, rc == 0
}
func collectStats(rows []endpoint) map[endpoint]traffic {
	result := map[endpoint]traffic{}
	for _, e := range rows {
		if v, on, ok := readTCP(e); ok && on {
			result[socketKey(e)] = v
		}
	}
	return result
}
func changeStats(e endpoint, on byte) bool {
	row, v6, ok := statsRow(e)
	if !ok {
		return false
	}
	index := 0
	if v6 {
		index = 1
	}
	set := setStats[index]
	if set.Find() != nil {
		return false
	}
	rc, _, _ := set.Call(uintptr(unsafe.Pointer(&row[0])), 1, uintptr(unsafe.Pointer(&on)), 0, 1, 0)
	return rc == 0
}
func eventName(key string) string { return "Local\\PortlightTCP-" + key }

// The restricted monitor reads counters directly. No paths, executable
// commands or socket tuples are accepted by the elevated sampler.
func tcpHelper(pidText, key string) int {
	id, err := strconv.ParseUint(pidText, 10, 32)
	if err != nil || id == 0 || len(key) != 32 {
		return 6
	}
	if _, err = hex.DecodeString(key); err != nil {
		return 6
	}
	pid := uint32(id)
	parent, err := syscall.OpenProcess(syscall.SYNCHRONIZE|0x1000, false, pid)
	if err != nil {
		return 6
	}
	defer syscall.CloseHandle(parent)
	exe, _ := os.Executable()
	sid, e1 := identity(pid)
	own, e2 := identity(uint32(os.Getpid()))
	if e1 != nil || e2 != nil || sid == "" || sid != own || exe == "" || !strings.EqualFold(exe, processName(pid)) {
		return 6
	}
	h, _, _ := kernel.NewProc("OpenEventW").Call(syscall.SYNCHRONIZE, 0, uintptr(unsafe.Pointer(wide(eventName(key)))))
	if h == 0 {
		return 6
	}
	stop := syscall.Handle(h)
	defer syscall.CloseHandle(stop)
	if readStats[0].Find() != nil || setStats[0].Find() != nil {
		return 6
	}
	owned := map[endpoint]bool{}
	// Never disable a counter that was already active before sampling.
	defer func() {
		for _, six := range []bool{false, true} {
			rows, _ := table(six, false)
			for _, e := range rows {
				if owned[e] {
					changeStats(e, 0)
				}
			}
		}
	}()
	for {
		if rc, _ := syscall.WaitForSingleObject(parent, 0); rc != 258 {
			return 0
		}
		if rc, _ := syscall.WaitForSingleObject(stop, 0); rc != 258 {
			return 0
		}
		present := map[endpoint]bool{}
		for _, six := range []bool{false, true} {
			rows, err := table(six, false)
			if err != nil {
				for e := range owned {
					if strings.Contains(e.Local, ":") == six {
						present[e] = true
					}
				}
				continue
			}
			for _, e := range rows {
				if e.State != "Established" || e.PID == pid || e.Scope == "Loopback" {
					continue
				}
				present[e] = true
				if _, on, ok := readTCP(e); ok && !on && changeStats(e, 1) {
					owned[e] = true
				}
			}
		}
		for e := range owned {
			if !present[e] {
				delete(owned, e)
			}
		}
		if rc, _ := syscall.WaitForSingleObject(stop, 1200); rc != 258 {
			return 0
		}
	}
}
func (w *window) toggleMeter() {
	if w.meterEvent != 0 {
		kernel.NewProc("SetEvent").Call(w.meterEvent)
		w.notice = "Stopping TCP counters…"
		return
	}
	if w.dialog("Measure upload and download per app?\n\nWindows requires administrator permission to enable byte counters on established TCP connections, including other processes on this PC. Portlight reads totals only. Short connections and UDP are excluded.\n\nSelect Stop rates or quit to end sampling. Firewall rules are unchanged.", 0x124) != 6 {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		w.notice = err.Error()
		return
	}
	var buf [16]byte
	rand.Read(buf[:])
	key := hex.EncodeToString(buf[:])
	h, _, err := kernel.NewProc("CreateEventW").Call(0, 1, 0, uintptr(unsafe.Pointer(wide(eventName(key)))))
	if h == 0 || err == syscall.Errno(183) {
		if h != 0 {
			syscall.CloseHandle(syscall.Handle(h))
		}
		w.notice = "TCP sampling unavailable."
		return
	}
	w.meterEvent = h
	w.meterDone = make(chan error, 1)
	s := w.svc
	s.Lock()
	s.generation++
	s.measure = collectStats
	s.Meter = true
	s.samples = sampler{}
	s.Unlock()
	w.paused = false
	w.notice = "Waiting for TCP counters. Rates need two samples. A dash means no measurement."
	done := w.meterDone
	go func() { done <- elevate(exe, fmt.Sprintf("--tcp %d %s", os.Getpid(), key)) }()
}
func (w *window) pollMeter() {
	select {
	case err := <-w.meterDone:
		syscall.CloseHandle(syscall.Handle(w.meterEvent))
		w.meterEvent = 0
		w.meterDone = nil
		s := w.svc
		s.Lock()
		s.generation++
		s.measure = nil
		s.Meter = false
		s.samples = sampler{}
		s.Rates = nil
		s.Unlock()
		w.order = 0
		w.snap.Meter = false
		w.snap.Rates = nil
		w.notice = "TCP sampling stopped."
		if err != nil {
			w.notice = "TCP sampling unavailable or cancelled. " + err.Error()
		}
	default:
	}
}

// TcpConnectionEstatsSynOpts is read-only. ActiveOpen records who initiated
// the TCP handshake, independent of the current upload/download rates.
func tcpDirection(e endpoint) int {
	if e.State == "Connecting" {
		return outbound
	}
	if e.State == "Syn received" {
		return inbound
	}
	row, six, ok := statsRow(e)
	if !ok {
		return 3
	}
	i := 0
	if six {
		i = 1
	}
	get := readStats[i]
	if get.Find() != nil {
		return 3
	}
	var ros struct {
		ActiveOpen       byte
		MssRcvd, MssSent uint32
	}
	ros.ActiveOpen = 255
	rc, _, _ := get.Call(uintptr(unsafe.Pointer(&row[0])), 0, 0, 0, 0, uintptr(unsafe.Pointer(&ros)), 0, unsafe.Sizeof(ros), 0, 0, 0)
	if rc != 0 || ros.ActiveOpen > 1 {
		return 3
	}
	return int(ros.ActiveOpen) + 1
}
