package main

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	trustDLL       = systemDLL("wintrust.dll")
	checkTrust     = trustDLL.NewProc("WinVerifyTrust")
	getProvider    = trustDLL.NewProc("WTHelperProvDataFromStateData")
	getSigner      = trustDLL.NewProc("WTHelperGetProvSignerFromChain")
	getCertificate = trustDLL.NewProc("WTHelperGetProvCertFromChain")
	certName       = systemDLL("crypt32.dll").NewProc("CertGetNameStringW")
	scmLib         = systemDLL("advapi32.dll")
	enumServices   = scmLib.NewProc("EnumServicesStatusExW")
	openManager    = scmLib.NewProc("OpenSCManagerW")
	closeManager   = scmLib.NewProc("CloseServiceHandle")
)

type trustFile struct {
	Size    uint32
	Path    *uint16
	File    syscall.Handle
	Subject *guid
}
type trustData struct {
	Size                   uint32
	Policy, SIP            uintptr
	UI, Revocation, Choice uint32
	Info                   *trustFile
	Action                 uint32
	State, URL             uintptr
	Flags, Context         uint32
	Settings               uintptr
}
type certificateHead struct {
	Size uint32
	Cert uintptr
}
type runningService struct {
	Name, Display                                                  *uint16
	Kind, State, Control, Exit, Code, Checkpoint, Wait, PID, Flags uint32
}

var (
	_ [88]byte = [unsafe.Sizeof(trustData{})]byte{}
	_ [32]byte = [unsafe.Sizeof(trustFile{})]byte{}
	_ [56]byte = [unsafe.Sizeof(runningService{})]byte{}
)

func publisher(state uintptr) string {
	for _, fn := range []*syscall.LazyProc{getProvider, getSigner, getCertificate, certName} {
		if fn.Find() != nil {
			return ""
		}
	}
	p, _, _ := getProvider.Call(state)
	if p == 0 {
		return ""
	}
	signer, _, _ := getSigner.Call(p, 0, 0, 0)
	if signer == 0 {
		return ""
	}
	ptr, _, _ := getCertificate.Call(signer, 0)
	if ptr == 0 {
		return ""
	}
	head := *(**certificateHead)(unsafe.Pointer(&ptr))
	if head.Size < 16 || head.Cert == 0 {
		return ""
	}
	var name [512]uint16
	n, _, _ := certName.Call(head.Cert, 4, 0, 0, uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)))
	if n <= 1 || n >= uintptr(len(name)) {
		return ""
	}
	return safeString(syscall.UTF16ToString(name[:n]))
}
func embeddedSignature(path string) signature {
	unknown := signature{Status: "Unavailable"}
	if (change{Action: "block", Path: path}).valid() != nil || checkTrust.Find() != nil {
		return unknown
	}
	if !fixed(path) {
		return unknown
	}
	f, err := os.Open(path)
	if err != nil {
		return unknown
	}
	defer f.Close()
	action := guid{Data1: 0x00aac56b, Data2: 0xcd44, Data3: 0x11d0, Data4: [8]byte{0x8c, 0xc2, 0, 0xc0, 0x4f, 0xc2, 0x95, 0xee}}
	file := trustFile{Size: 32, Path: wide(path), File: syscall.Handle(f.Fd())}
	// WTD_UI_NONE, WTD_CHOICE_FILE, WTD_STATEACTION_VERIFY,
	// WTD_CACHE_ONLY_URL_RETRIEVAL and WTD_REVOCATION_CHECK_NONE.
	data := trustData{Size: 88, UI: 2, Choice: 1, Info: &file, Action: 1, Flags: 0x1010}
	call := func() uint32 {
		rc, _, _ := checkTrust.Call(^uintptr(0), uintptr(unsafe.Pointer(&action)), uintptr(unsafe.Pointer(&data)))
		runtime.KeepAlive(file)
		return uint32(rc)
	}
	rc := call()
	defer func() { data.Action = 2; call() }()
	switch rc {
	case 0:
		return signature{"Verified", publisher(data.State)}
	case 0x800b0100:
		return signature{Status: "No embedded signature"}
	case 0x80096010:
		return signature{Status: "Digest mismatch"}
	default:
		return signature{Status: fmt.Sprintf("Unverified (%08X)", rc)}
	}
}
func serviceNames() map[uint32]string {
	result := map[uint32]string{}
	h, _, _ := openManager.Call(0, 0, 4)
	if h == 0 {
		return result
	}
	defer closeManager.Call(h)
	var resume uint32
	b := make([]byte, 256<<10)
	for page := 0; page < 16; page++ {
		var needed, n uint32
		ok, _, err := enumServices.Call(h, 0, 0x30, 1, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&resume)), 0)
		if ok == 0 && err != syscall.Errno(234) {
			break
		}
		if n == 0 || n > uint32(len(b)/56) {
			break
		}
		items := unsafe.Slice((*runningService)(unsafe.Pointer(&b[0])), int(n))
		str := func(p *uint16) string {
			d := uintptr(unsafe.Pointer(p)) - uintptr(unsafe.Pointer(&b[0]))
			if d >= uintptr(len(b)) || d%2 != 0 {
				return ""
			}
			return safeString(syscall.UTF16ToString(unsafe.Slice(p, min(512, (len(b)-int(d))/2))))
		}
		for _, v := range items {
			if v.PID == 0 {
				continue
			}
			name, display := str(v.Name), str(v.Display)
			if display != "" && display != name {
				name += " (" + display + ")"
			}
			if result[v.PID] != "" {
				result[v.PID] += ", "
			}
			result[v.PID] += name
		}
		if ok != 0 {
			break
		}
	}
	return result
}

// Signature reads and Service Control Manager calls stay off the UI and
// sampling threads. Publish immutable snapshots. History does not inherit
// a later process's hosted services when Windows reuses its PID.
func (s *service) identities(stop <-chan struct{}) {
	type cached struct {
		v            signature
		size         int64
		mod, checked time.Time
	}
	cache := map[string]cached{}
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		s.Lock()
		rows, events := s.Live, s.Events
		s.Unlock()
		svc := serviceNames()
		s.Lock()
		s.Services = svc
		s.Unlock()
		want := map[string]bool{}
		for _, e := range rows {
			if e.Path != "" {
				want[e.Path] = true
			}
		}
		for _, e := range events {
			if e.Path != "" {
				want[e.Path] = true
			}
		}
		var paths []string
		for path := range want {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		published := map[string]signature{}
		for _, path := range paths {
			select {
			case <-stop:
				return
			default:
			}
			old, ok := cache[path]
			if !ok || time.Since(old.checked) > 10*time.Second {
				old.checked = time.Now()
				if (change{Action: "block", Path: path}).valid() != nil || !fixed(path) {
					old.v = signature{Status: "Unavailable"}
				} else if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() {
					old.v = signature{Status: "Unavailable"}
					old.mod = time.Time{}
				} else if !ok || !old.mod.Equal(st.ModTime()) || old.size != st.Size() {
					old.v = embeddedSignature(path)
					old.mod = st.ModTime()
					old.size = st.Size()
				}
				cache[path] = old
			}
			published[path] = old.v
			if !ok && len(published)%8 == 0 {
				s.Lock()
				partial := cloneMap(s.Sign)
				for k, v := range published {
					partial[k] = v
				}
				s.Sign = partial
				s.Unlock()
			}
		}
		for path := range cache {
			if !want[path] {
				delete(cache, path)
			}
		}
		s.Lock()
		s.Sign = published
		s.Unlock()
	}
}
func fixed(path string) bool {
	if len(path) < 3 || !strings.HasPrefix(path[1:], ":\\") {
		return false
	}
	drive, _, _ := kernel.NewProc("GetDriveTypeW").Call(uintptr(unsafe.Pointer(wide(path[:3]))))
	return drive == 3
}
