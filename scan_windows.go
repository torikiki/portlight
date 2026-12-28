package main

import (
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

type windowsHost struct{}

var (
	kernel    = syscall.NewLazyDLL("kernel32.dll")
	systemDir = func() string {
		b := make([]uint16, 32768)
		n, _, _ := kernel.NewProc("GetSystemDirectoryW").Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
		if n == 0 || n >= uintptr(len(b)) {
			panic("Windows system directory unavailable")
		}
		return syscall.UTF16ToString(b)
	}()
	iphelper  = systemDLL("iphlpapi.dll")
	tcpTable  = iphelper.NewProc("GetExtendedTcpTable")
	udpTable  = iphelper.NewProc("GetExtendedUdpTable")
	ifEntry   = iphelper.NewProc("GetIfEntry2")
	imageName = kernel.NewProc("QueryFullProcessImageNameW")
)

func systemDLL(name string) *syscall.LazyDLL { return syscall.NewLazyDLL(systemDir + "\\" + name) }
func processName(pid uint32) string {
	h, err := syscall.OpenProcess(0x1000, false, pid)
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)
	b := make([]uint16, 2048)
	n := uint32(len(b))
	ok, _, _ := imageName.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)))
	if ok == 0 {
		return ""
	}
	return syscall.UTF16ToString(b[:n])
}
func table(v6, udp bool) ([]endpoint, error) {
	family, class, api := uintptr(2), uintptr(5), tcpTable
	if udp {
		class = 1
		api = udpTable
	}
	if v6 {
		family = 23
	}
	n := uint32(65536)
	for i := 0; i < 5 && n <= 64<<20; i++ {
		b := make([]byte, n)
		ret, _, _ := api.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0, family, class, 0)
		if ret == 122 {
			continue
		}
		if ret != 0 {
			return nil, syscall.Errno(ret)
		}
		return decode(b, v6, udp)
	}
	return nil, fmt.Errorf("table changed too quickly")
}

// MIB_IF_ROW2 (64-bit ABI). Use per-interface deltas to tolerate reconnects.
type ifRow struct {
	Luid                                                uint64
	Index                                               uint32
	Guid                                                [16]byte
	Alias, Description                                  [257]uint16
	AddressLength                                       uint32
	Address, Physical                                   [32]byte
	MTU, Kind, Tunnel, Media, Medium, Access, Direction uint32
	Flags                                               byte
	Oper, Admin, Status                                 uint32
	Network                                             [16]byte
	Connection                                          uint32
	Tx, Rx, In                                          uint64
	InOther                                             [8]uint64
	Out                                                 uint64
	Remaining                                           [8]uint64
}

func counters() (map[uint64]traffic, error) {
	values := map[uint64]traffic{}
	adapters, err := net.Interfaces()
	if err != nil {
		return values, err
	}
	for _, a := range adapters {
		if a.Flags&net.FlagUp == 0 || a.Flags&net.FlagLoopback != 0 {
			continue
		}
		row := ifRow{Index: uint32(a.Index)}
		ret, _, _ := ifEntry.Call(uintptr(unsafe.Pointer(&row)))
		if ret != 0 {
			err = syscall.Errno(ret)
			continue
		}
		values[row.Luid] = traffic{row.In, row.Out}
	}
	return values, err
}
func (windowsHost) collect() ([]endpoint, map[uint64]traffic, string) {
	out := []endpoint{}
	problems := []string{}
	paths := map[uint32]string{}
	var hints map[uint32]string
	for _, udp := range []bool{false, true} {
		for _, v6 := range []bool{false, true} {
			rows, err := table(v6, udp)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s%d: %v", map[bool]string{true: "UDP", false: "TCP"}[udp], map[bool]int{true: 6, false: 4}[v6], err))
				continue
			}
			for _, e := range rows {
				if e.PID == uint32(os.Getpid()) {
					continue
				}
				p, ok := paths[e.PID]
				if !ok {
					p = processName(e.PID)
					paths[e.PID] = p
				}
				e.Path = p
				e.App = base(p)
				if p == "" {
					e.App = fmt.Sprintf("PID %d", e.PID)
					if hints == nil {
						hints = processHints()
					}
					if n := hints[e.PID]; n != "" {
						e.App = fmt.Sprintf("PID %d  ·  %s", e.PID, safeString(n))
					}
					if e.PID == 4 {
						e.App = "System"
					}
				}
				if e.Remote != "" {
					e.Direction = tcpDirection(e)
				}
				out = append(out, e)
			}
		}
	}
	values, err := counters()
	if err != nil {
		problems = append(problems, "Adapter counters: "+err.Error())
	}
	return out, values, strings.Join(problems, " / ")
}
