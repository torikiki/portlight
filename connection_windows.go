package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"syscall"
	"unsafe"
)

// This fallback only supplies a name for display. It is never a rule target.
func processHints() map[uint32]string {
	out := map[uint32]string{}
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer syscall.CloseHandle(snap)
	var item syscall.ProcessEntry32
	item.Size = uint32(unsafe.Sizeof(item))
	for err = syscall.Process32First(snap, &item); err == nil; err = syscall.Process32Next(snap, &item) {
		out[item.ProcessID] = syscall.UTF16ToString(item.ExeFile[:])
	}
	return out
}
func sendConnection(q connectionRequest) error {
	if !q.valid() {
		return fmt.Errorf("Choose a supported TCP connection.")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	b, err := json.Marshal(q)
	if err != nil {
		return err
	}
	return elevate(exe, "--connection "+base64.RawURLEncoding.EncodeToString(b))
}
func (q connectionRequest) live() bool {
	if !q.valid() {
		return false
	}
	rows, err := table(netip.MustParseAddr(q.Remote).Is6(), false)
	return err == nil && q.matches(rows)
}
func connectionHelper(arg string) int {
	data, err := base64.RawURLEncoding.DecodeString(arg)
	var q connectionRequest
	if err != nil || json.Unmarshal(data, &q) != nil || !q.valid() {
		return 1
	}
	if q.Op == "disconnect" {
		row, ok := q.deleteRow()
		if !ok || !q.live() {
			return 3
		}
		name := safeString(processName(q.PID))
		if name == "" {
			name = "Path unavailable"
		}
		detail := fmt.Sprintf("Disconnect this one established TCP connection?\n\nPID %d    %s\nLocal    %s\nRemote    %s\n\nThis may interrupt a transfer. The app can reconnect. No firewall rule will be created.", q.PID, name, targetText(q.Local, q.Port), targetText(q.Remote, q.Peer))
		if box(detail, 0x134) != 6 {
			return 2
		}
		api := iphelper.NewProc("SetTcpEntry")
		if err := api.Find(); err != nil {
			return 5
		}
		if !q.live() {
			return 3
		}
		rc, _, _ := api.Call(uintptr(unsafe.Pointer(&row[0])))
		if rc != 0 {
			box(apiErr("Disconnect", rc).Error(), 16)
			return 5
		}
		return 0
	}
	// Do not infer identity from an old PID or executable basename. Re-check
	// the full socket before and after the elevated limited-access query.
	var path string
	if q.live() {
		p := processName(q.PID)
		if p != "" && (change{Action: "block", Path: p}).valid() == nil && q.live() {
			path = p
		}
	}
	if q.Op == "resolve" {
		if path == "" {
			box("Windows could not verify the current program path for this connection. The socket may have closed or the process may be protected.\n\nNo app rule was created. To restrict this specific address and TCP port, choose Block endpoint.", 48)
			return 4
		}
		return confirmRule(change{Action: "block", Path: path})
	}
	// A missing path is only usable for a single IP plus TCP port. The
	// privileged confirmation always discloses the actual rule scope.
	return confirmRule(change{Action: "block", Path: path, IP: q.Remote, TCP: q.Peer})
}
