package main

// Temporary, opt-in WFP session. Its private sublayer contains one
// non-loopback block per family for this SID. Soft permits for approved
// application IDs only exempt them from this sublayer's default block.
import (
	"crypto/rand"
	"errors"
	"fmt"

	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

type display struct{ Name, Desc *uint16 }
type wSession struct {
	Key              guid
	Display          display
	Flags, Wait, PID uint32
	SID, User        uintptr
	Kernel           int32
}
type wLayer struct {
	Key      guid
	Display  display
	Flags    uint32
	Provider *guid
	Data     blob
	Weight   uint16
}
type wValue struct {
	Kind  uint32
	Value uintptr
}
type wCond struct {
	Key   guid
	Match uint32
	Value wValue
}
type wAction struct {
	Type uint32
	Key  guid
}
type wFilter struct {
	Key        guid
	Display    display
	Flags      uint32
	Provider   *guid
	Data       blob
	Layer, Sub guid
	Weight     wValue
	N          uint32
	Conds      *wCond
	Action     wAction
	Context    [2]uint64
	Reserved   *guid
	ID         uint64
	Effective  wValue
}
type wSub struct {
	Template uintptr
	Flags    uint32
	Key      guid
}

var (
	_             [72]byte  = [unsafe.Sizeof(wSession{})]byte{}
	_             [72]byte  = [unsafe.Sizeof(wLayer{})]byte{}
	_             [200]byte = [unsafe.Sizeof(wFilter{})]byte{}
	_             [40]byte  = [unsafe.Sizeof(wCond{})]byte{}
	_             [104]byte = [unsafe.Sizeof(wHeader{})]byte{}
	_             [120]byte = [unsafe.Sizeof(wEvent{})]byte{}
	fw                      = systemDLL("fwpuclnt.dll")
	connectLayers           = []guid{
		{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}},
		{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}},
	}
	userKey  = guid{Data1: 0xaf043a0a, Data2: 0xb34d, Data3: 0x4f86, Data4: [8]byte{0x97, 0x9c, 0xc9, 0x03, 0x71, 0xaf, 0x6e, 0x66}}
	flagsKey = guid{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
	appKey   = guid{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
)

type gate struct {
	engine, sub uintptr
	key         guid
	sd          *blob
	block       [2]atomic.Uint64
	permits     map[string][2]uint64
	events      chan attempt
	lost        atomic.Uint32
	deadline    time.Time
}

func apiErr(name string, rc uintptr) error {
	if rc == 0 {
		return nil
	}
	return fmt.Errorf("%s failed (0x%08X). %v", name, uint32(rc), syscall.Errno(rc))
}
func identity(pid uint32) (string, error) {
	h, err := syscall.OpenProcess(0x1000, false, pid)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	var t syscall.Token
	if err = syscall.OpenProcessToken(h, syscall.TOKEN_QUERY, &t); err != nil {
		return "", err
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String()
}
func (g *gate) close() {
	if g.sub != 0 {
		fw.NewProc("FwpmNetEventUnsubscribe0").Call(g.engine, g.sub)
		g.sub = 0
	}
	if g.engine != 0 {
		fw.NewProc("FwpmEngineClose0").Call(g.engine)
		g.engine = 0
	}
	if g.sd != nil && g.sd.Data != nil {
		kernel.NewProc("LocalFree").Call(uintptr(g.sd.Data))
		g.sd = nil
	}
}
func (g *gate) transaction(fn func() error) error {
	r, _, _ := fw.NewProc("FwpmTransactionBegin0").Call(g.engine, 0)
	if r != 0 {
		return apiErr("Start filtering transaction", r)
	}
	err := fn()
	if err == nil {
		r, _, _ = fw.NewProc("FwpmTransactionCommit0").Call(g.engine)
		err = apiErr("Commit filters", r)
	}
	if err != nil {
		fw.NewProc("FwpmTransactionAbort0").Call(g.engine)
	}
	return err
}
func (g *gate) add(layer guid, path string) (uint64, error) {
	if g.sd == nil || g.sd.N == 0 || g.sd.Data == nil {
		return 0, errors.New("Missing user scope")
	}
	conditions := []wCond{
		{userKey, 0, wValue{14, uintptr(unsafe.Pointer(g.sd))}},
		{flagsKey, 8, wValue{3, 1}}, // FWP_MATCH_FLAGS_NONE_SET, IS_LOOPBACK
	}
	kind, rank := uint32(4097), uintptr(1)
	var app blob
	var pin runtime.Pinner
	pin.Pin(&app)
	defer pin.Unpin()
	var data []uint16
	if path != "" {
		data = syscall.StringToUTF16(path)
		app = blob{uint32(len(data) * 2), unsafe.Pointer(&data[0])}
		conditions = append(conditions, wCond{appKey, 0, wValue{12, uintptr(unsafe.Pointer(&app))}})
		kind, rank = 4098, 12
	}
	f := wFilter{Display: display{Name: wide("Portlight Ask • temporary")}, Layer: layer, Sub: g.key, Weight: wValue{1, rank}, N: uint32(len(conditions)), Conds: &conditions[0], Action: wAction{Type: kind}}
	var id uint64
	r, _, _ := fw.NewProc("FwpmFilterAdd0").Call(g.engine, uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(&app)
	runtime.KeepAlive(data)
	runtime.KeepAlive(g.sd)
	return id, apiErr("Install temporary filter", r)
}
func (g *gate) allow(path string, allow bool) error {
	if !validID(path) {
		return errors.New("Cannot grant access without a standard local WFP app ID.")
	}
	ids, exists := g.permits[path]
	if allow == exists {
		return nil
	}
	err := g.transaction(func() error {
		for i, layer := range connectLayers {
			if allow {
				id, e := g.add(layer, path)
				if e != nil {
					return e
				}
				ids[i] = id
			} else {
				r, _, _ := fw.NewProc("FwpmFilterDeleteById0").Call(g.engine, uintptr(ids[i]))
				if r != 0 {
					return apiErr("Revoke exemption", r)
				}
			}
		}
		return nil
	})
	if err == nil {
		if allow {
			g.permits[path] = ids
		} else {
			delete(g.permits, path)
		}
	}
	return err
}
func (g *gate) onEvent(_ uintptr, evt *wEvent) uintptr {
	if evt == nil || evt.Kind != 3 || evt.Drop == nil || evt.Drop.ID == 0 {
		return 0
	}
	id := evt.Drop.ID
	if g.block[0].Load() != id && g.block[1].Load() != id {
		return 0
	}
	path, dest, ok := decodeAttempt(evt.Header)
	if !ok {
		g.lost.Add(1)
		return 0
	}
	select {
	case g.events <- attempt{Path: path, Target: dest, When: time.Now()}:
	default:
		g.lost.Add(1)
	}
	return 0
}
func (g *gate) open(sid string) error {
	g.events = make(chan attempt, 1024)
	g.permits = map[string][2]uint64{}
	g.sd = &blob{}
	sddl := wide("D:(A;;0x00000001;;;" + sid + ")")
	ok, _, err := systemDLL("advapi32.dll").NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(uintptr(unsafe.Pointer(sddl)), 1, uintptr(unsafe.Pointer(&g.sd.Data)), uintptr(unsafe.Pointer(&g.sd.N)))
	if ok == 0 {
		return err
	}
	sess := wSession{Display: display{Name: wide("Portlight Ask session")}, Flags: 1, Wait: 3000}
	r, _, _ := fw.NewProc("FwpmEngineOpen0").Call(0, 10, 0, uintptr(unsafe.Pointer(&sess)), uintptr(unsafe.Pointer(&g.engine)))
	if r != 0 {
		return apiErr("Open Windows Filtering Platform", r)
	}
	var option *wValue
	r, _, _ = fw.NewProc("FwpmEngineGetOption0").Call(g.engine, 0, uintptr(unsafe.Pointer(&option)))
	if r != 0 {
		return apiErr("Check network event collection", r)
	}
	if option == nil {
		return errors.New("Unable to read network event status")
	}
	enabled := option.Kind == 3 && uint32(option.Value) != 0
	fw.NewProc("FwpmFreeMemory0").Call(uintptr(unsafe.Pointer(&option)))
	if !enabled {
		return errors.New("Windows network event collection is disabled. Ask mode cannot start. No policy was changed.")
	}
	sub := wSub{}
	cb := syscall.NewCallback(g.onEvent)
	r, _, _ = fw.NewProc("FwpmNetEventSubscribe1").Call(g.engine, uintptr(unsafe.Pointer(&sub)), cb, 0, uintptr(unsafe.Pointer(&g.sub)))
	if r != 0 {
		return apiErr("Subscribe to network decisions", r)
	}
	rand.Read(unsafe.Slice((*byte)(unsafe.Pointer(&g.key)), 16))
	g.key.Data3 = (g.key.Data3 & 0xfff) | 0x4000
	g.key.Data4[0] = (g.key.Data4[0] & 63) | 128
	return g.transaction(func() error {
		layer := wLayer{Key: g.key, Display: display{Name: wide("Portlight • temporary decisions")}, Weight: 0x5000}
		rc, _, _ := fw.NewProc("FwpmSubLayerAdd0").Call(g.engine, uintptr(unsafe.Pointer(&layer)), 0)
		if rc != 0 {
			return apiErr("Create isolated filter group", rc)
		}
		for i, l := range connectLayers {
			id, e := g.add(l, "")
			if e != nil {
				return e
			}
			g.block[i].Store(id)
		}
		return nil
	})
}
func askMain(arg string) {
	pid, err := strconv.ParseUint(arg, 10, 32)
	if err != nil || pid == 0 {
		return
	}
	parent, err := syscall.OpenProcess(syscall.SYNCHRONIZE|0x1000, false, uint32(pid))
	if err != nil {
		box("Could not verify the monitor process.", 16)
		return
	}
	defer syscall.CloseHandle(parent)
	exe, _ := os.Executable()
	sid, err := identity(uint32(pid))
	own, other := identity(uint32(os.Getpid()))
	if err != nil || other != nil || sid == "" || sid != own || exe == "" || !strings.EqualFold(exe, processName(uint32(pid))) {
		box("Ask mode requires the same Windows account for the monitor and administrator prompt.", 16)
		return
	}
	mutex, _, e := kernel.NewProc("CreateMutexW").Call(0, 0, uintptr(unsafe.Pointer(wide("Local\\PortlightAsk2"))))
	if mutex == 0 || e == syscall.Errno(183) {
		box("Ask mode is already running or unavailable.", 48)
		return
	}
	defer syscall.CloseHandle(syscall.Handle(mutex))
	if box("Start a 10-minute Ask session?\n\nThis may immediately interrupt existing connections, including trading, VPN and remote access. Use only at the local PC when a short interruption is safe.\n\nPortlight will block outbound network attempts for your Windows account until you approve each application. Other accounts, services running as SYSTEM and loopback are outside its scope. An allowed app must retry.\n\nClose the Ask window or press Esc to stop. Temporary blocks and approvals expire when Ask mode stops.", 0x134) != 6 {
		return
	}
	if rc, _ := syscall.WaitForSingleObject(parent, 0); rc != 258 {
		return
	}
	gate := &gate{deadline: time.Now().Add(10 * time.Minute)}
	defer gate.close()
	// This helper owns no persistent policy. Enforce expiry independently of
	// the GUI, including while a modal window is open or its thread is stuck.
	go func() {
		for {
			rc, e := syscall.WaitForSingleObject(parent, 500)
			if e != nil || rc != 258 || time.Now().After(gate.deadline) {
				os.Exit(0)
			}
		}
	}()
	if err := gate.open(sid); err != nil {
		gate.close()
		box(err.Error()+"\nAsk mode did not start.", 16)
		return
	}
	runWindow(&window{guard: gate})
}
