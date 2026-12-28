package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"unsafe"
)

var (
	user     = systemDLL("user32.dll")
	shell    = systemDLL("shell32.dll")
	message  = user.NewProc("MessageBoxW")
	execute  = shell.NewProc("ShellExecuteExW")
	trayIcon = shell.NewProc("Shell_NotifyIconW")
	post     = user.NewProc("PostMessageW")
	hwnd     atomic.Uintptr
)

func wide(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		panic(err)
	}
	return p
}
func box(s string, style uintptr) uintptr {
	ret, _, _ := message.Call(0, uintptr(unsafe.Pointer(wide(s))), uintptr(unsafe.Pointer(wide("Portlight"))), style|0x10000|0x40000)
	return ret
}

type fileBox struct {
	Size                           uint32
	Owner, Instance                uintptr
	Filter, Custom                 *uint16
	MaxCustom, Index               uint32
	File                           *uint16
	MaxFile                        uint32
	FileTitle                      *uint16
	MaxTitle                       uint32
	Initial, Title                 *uint16
	Flags                          uint32
	Offset, Extension              uint16
	DefExt                         *uint16
	Data, Hook, Template, Reserved uintptr
	Reserved2, FlagsEx             uint32
}

func (windowsHost) choose() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hr, _, _ := coInit.Call(0, 2)
	if !failed(hr) {
		defer coEnd.Call()
	}
	file := make([]uint16, 2048)
	filter := append(syscall.StringToUTF16("Applications (*.exe)"), syscall.StringToUTF16("*.exe")...)
	filter = append(filter, 0)
	dlg := fileBox{Filter: &filter[0], Index: 1, File: &file[0], MaxFile: uint32(len(file)), Title: wide("Choose a program to block outbound"), Flags: 0x1000 | 0x800 | 0x8 | 0x4 | 0x80000}
	dlg.Size = uint32(unsafe.Sizeof(dlg))
	ok, _, _ := systemDLL("comdlg32.dll").NewProc("GetOpenFileNameW").Call(uintptr(unsafe.Pointer(&dlg)))
	if ok == 0 {
		return "", errors.New("No program selected.")
	}
	return syscall.UTF16ToString(file), nil
}

type shellInfo struct {
	Size, Mask                   uint32
	Owner                        uintptr
	Verb, File, Args, Dir        *uint16
	Show                         int32
	Instance, IDList, Class, Key uintptr
	Hotkey                       uint32
	Icon                         uintptr
	Process                      syscall.Handle
}

func elevate(file, params string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hr, _, _ := coInit.Call(0, 2)
	if !failed(hr) {
		defer coEnd.Call()
	}
	info := shellInfo{File: wide(file), Mask: 0x500, Show: 1}
	info.Size = uint32(unsafe.Sizeof(info))
	{
		info.Mask |= 0x40
		info.Verb = wide("runas")
		info.Args = wide(params)
		info.Dir = wide(systemDir)
	}
	ok, _, err := execute.Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		return err
	}
	{
		if info.Process == 0 {
			return errors.New("Unable to verify the firewall helper.")
		}
		defer syscall.CloseHandle(info.Process)
		if _, err := syscall.WaitForSingleObject(info.Process, syscall.INFINITE); err != nil {
			return err
		}
		var status uint32
		if err := syscall.GetExitCodeProcess(info.Process, &status); err != nil {
			return err
		}
		if status == 7 {
			return errors.New("Some sessions changed or could not be disconnected. Review Connections.")
		}
		if status == 6 {
			return errors.New("Check Windows counter support and use the same administrator account.")
		}
		if status == 3 {
			return errors.New("Connection closed or changed. Select a current row.")
		}
		if status == 4 {
			return errors.New("No verified executable path. Use Block endpoint for a specific IP and TCP port.")
		}
		if status == 5 {
			return errors.New("Disconnect failed. Refresh Connections to check the current state.")
		}
		if status == 2 {
			return errors.New("Cancelled. No changes made.")
		}
		if status != 0 {
			return errors.New("Could not verify the change. Review Windows Firewall.")
		}
	}
	return nil
}
func (windowsHost) apply(c change) error {
	if err := c.valid(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	data, _ := json.Marshal(c)
	return elevate(exe, "--rule "+base64.RawURLEncoding.EncodeToString(data))
}
func helper(payload string) int {
	var c change
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || json.Unmarshal(b, &c) != nil || c.valid() != nil {
		return 1
	}
	return confirmRule(c)
}
func confirmRule(c change) int {
	if c.valid() != nil {
		return 1
	}
	verb := "Block outbound connections?"
	details := "This persists after exit and restart, on every network profile."
	if c.Action == "remove" {
		verb = "Remove this Portlight block?"
		details = "Other firewall restrictions will stay in place."
	}
	dest := c.IP
	if dest == "" {
		dest = "All destinations, including your LAN"
	}
	if strings.EqualFold(base(c.Path), "svchost.exe") {
		details += "\nWarning: this affects multiple Windows services."
	}
	scope := c.Path
	if c.TCP != 0 {
		dest = "TCP   " + targetText(c.IP, c.TCP)
	}
	if c.Path == "" {
		scope = "ALL APPS on this PC"
		if c.Action == "block" {
			details += "\n\nThis affects every app using this IP and TCP port, including unrelated services. It does not block the rest of the IP or port."
		}
	}
	if box(verb+"\n\n"+scope+"\n\n"+dest+"\n"+details, 0x134) != 6 {
		return 2
	}
	if c.Action == "block" && c.Path != "" {
		if file, err := os.Stat(c.Path); err != nil || !file.Mode().IsRegular() {
			box("This program could not be verified.", 16)
			return 1
		}
		drive, _, _ := kernel.NewProc("GetDriveTypeW").Call(uintptr(unsafe.Pointer(wide(c.Path[:3]))))
		if drive != 3 {
			box("Select a program on a local fixed drive.", 16)
			return 1
		}
	}
	if err := editRule(c); err != nil {
		box(err.Error(), 16)
		return 1
	}
	return 0
}

type notifyData struct {
	Size                uint32
	Wnd                 uintptr
	ID, Flags, Callback uint32
	Icon                uintptr
	Tip                 [128]uint16
	State, Mask         uint32
	Info                [256]uint16
	Timeout             uint32
	Title               [64]uint16
	InfoFlags           uint32
	Guid                guid
	Balloon             uintptr
}

func notify(w uintptr, op uintptr, title, body string) bool {
	d := notifyData{Wnd: w, ID: 1, Flags: 7, Callback: 0x8010}
	d.Size = uint32(unsafe.Sizeof(d))
	if op == 0 {
		d.Icon, _, _ = user.NewProc("LoadIconW").Call(module(), 1)
		if d.Icon == 0 {
			d.Icon, _, _ = user.NewProc("LoadIconW").Call(0, 32512)
		}
		tip := "Portlight  |  Click to open, right-click for network controls"
		if len(os.Args) > 1 && os.Args[1] == "--ask" {
			tip = "Portlight Ask  |  Click to review, right-click to stop"
		}
		copy(d.Tip[:], syscall.StringToUTF16(tip))
	} else if op == 1 {
		d.Flags = 16
		d.InfoFlags = 1
		copy(d.Title[:63], syscall.StringToUTF16(title))
		copy(d.Info[:255], syscall.StringToUTF16(body))
	}
	ok, _, _ := trayIcon.Call(op, uintptr(unsafe.Pointer(&d)))
	return ok != 0
}
func (windowsHost) alert(list []record) {
	if w := hwnd.Load(); w != 0 {
		title := "New app observed"
		if len(list) > 1 {
			title = fmt.Sprintf("%d new apps observed", len(list))
		}
		notify(w, 1, title, fmt.Sprintf("%s  •  %s:%d\nClick to review network activity.", list[0].App, list[0].Remote, list[0].Peer))
	}
}
func module() uintptr { m, _, _ := kernel.NewProc("GetModuleHandleW").Call(0); return m }

type wndClass struct {
	Style                       uint32
	Proc                        uintptr
	ClassExtra, WndExtra        int32
	Module, Icon, Cursor, Brush uintptr
	Menu, Name                  *uint16
}
type msg struct {
	Wnd     uintptr
	Event   uint32
	W, L    uintptr
	Time    uint32
	X, Y    int32
	Private uint32
}

func start(args []string) {
	if len(args) == 3 && args[1] == "--lockdown" {
		os.Exit(lockHelper(args[2]))
	}
	if len(args) == 3 && args[1] == "--manage" {
		os.Exit(manageHelper(args[2]))
	}
	if len(args) == 2 && (args[1] == "--export" || args[1] == "--restore") {
		os.Exit(backupHelper(args[1] == "--restore"))
	}
	if len(args) == 4 && args[1] == "--tcp" {
		os.Exit(tcpHelper(args[2], args[3]))
	}
	if len(args) == 3 && args[1] == "--disconnect-group" {
		os.Exit(disconnectGroupHelper(args[2]))
	}
	if len(args) == 3 && args[1] == "--connection" {
		os.Exit(connectionHelper(args[2]))
	}
	if len(args) == 3 && args[1] == "--rule" {
		os.Exit(helper(args[2]))
	}
	if len(args) == 3 && args[1] == "--ask" {
		askMain(args[2])
		return
	}
	if len(args) != 1 {
		return
	}
	handle, _, mutexErr := kernel.NewProc("CreateMutexW").Call(0, 0, uintptr(unsafe.Pointer(wide("Local\\PortlightNative2"))))
	if handle == 0 {
		box("Unable to start Portlight.", 16)
		return
	}
	defer syscall.CloseHandle(syscall.Handle(handle))
	// Show the existing dashboard if the user launches the app twice.
	find := user.NewProc("FindWindowW")
	name := wide("PortlightDesktop2")
	if w, _, _ := find.Call(uintptr(unsafe.Pointer(name)), 0); w != 0 {
		post.Call(w, 0x8010, 1, 0x202)
		return
	}
	if mutexErr == syscall.Errno(183) {
		box("Portlight is already running. Click its tray icon to reopen.", 64)
		return
	}
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		box("Cannot determine current user privileges.", 16)
		return
	}
	var elevated, needed uint32
	err = syscall.GetTokenInformation(token, syscall.TokenElevation, (*byte)(unsafe.Pointer(&elevated)), 4, &needed)
	token.Close()
	if err != nil || elevated != 0 {
		box("Please start Portlight normally as a standard user. Portlight requests elevation when needed.", 48)
		return
	}
	monitorMain()
}
