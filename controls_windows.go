package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

func (w *window) clipboard() string {
	opened, _, _ := user.NewProc("OpenClipboard").Call(w.handle)
	if opened == 0 {
		return ""
	}
	defer user.NewProc("CloseClipboard").Call()
	h, _, _ := user.NewProc("GetClipboardData").Call(13)
	if h == 0 {
		return ""
	}
	n, _, _ := kernel.NewProc("GlobalSize").Call(h)
	if n < 2 {
		return ""
	}
	ptr, _, _ := kernel.NewProc("GlobalLock").Call(h)
	if ptr == 0 {
		return ""
	}
	defer kernel.NewProc("GlobalUnlock").Call(h)
	value := strings.TrimSpace(syscall.UTF16ToString(unsafe.Slice(*(**uint16)(unsafe.Pointer(&ptr)), min(int(n/2), 2048))))
	if len(value) > 1024 || safeString(value) != value {
		return ""
	}
	return value
}
func (w *window) policyAction(act string, q editRequest) {
	if w.busy || w.ask {
		return
	}
	if act == "restore" && (w.asking || w.hasLock() || w.dialog("Restore an entire Windows firewall policy? This replaces rules and profile settings. A current policy backup will be created before import. You will review the selected file again before any change.", 0x134) != 6) {
		return
	}
	w.busy = true
	w.paused = false
	w.selected = ""
	go func() {
		var err error
		msg := "Windows rule updated."
		if q.Field == "Delete" {
			msg = "Windows rule deleted."
		}
		if act == "restore" || act == "export" {
			var exe string
			exe, err = os.Executable()
			if err == nil {
				err = elevate(exe, "--"+act)
			}
			msg = "Windows policy exported."
			if act == "restore" {
				msg = "Policy imported. Review the refreshed rules."
			}
		} else {
			err = sendEdit(q)
		}
		if err != nil {
			msg = err.Error()
		}
		w.svc.refresh()
		w.finished <- completion{false, msg}
	}()
}
func (w *window) ruleCommand(b hit) bool {
	if w.tab != 5 || w.ask {
		return false
	}
	act := b.action
	if d := w.edit; d != nil {
		switch {
		case act == "cancelEdit":
			w.edit = nil
		case act == "editText":
			d.replace = false
		case strings.HasPrefix(act, "field"):
			if index, err := strconv.Atoi(act[5:]); err == nil {
				d.selectField(index)
			}
		case strings.HasPrefix(act, "option"):
			i, err := strconv.Atoi(act[6:])
			choices := d.fields[d.index].options
			if err == nil && i >= 0 && i < len(choices) {
				d.value = choices[i]
				d.problem = ""
			}
		case act == "saveEdit":
			if w.busy {
				return true
			}
			req := d.request()
			if _, err := req.change(d.rule.firewallRule); err != nil {
				d.problem = err.Error()
				return true
			}
			e, ok := w.chosen()
			if !ok || e.fw == nil || e.fw.id != req.ID || e.fw.identical != 1 || w.snap.Policy.Checked == 0 {
				d.problem = "This rule changed. Cancel and refresh the list."
				return true
			}
			w.edit = nil
			w.policyAction(act, req)
		default:
			if strings.HasPrefix(act, "tab") {
				w.edit = nil
				return false
			}
			if act == "quit" || act == "help" {
				return false
			}
		}
		return true
	}
	if strings.HasPrefix(act, "filter") {
		if n, err := strconv.Atoi(act[6:]); err == nil {
			w.filter.toggle(n)
		}
		w.offset = 0
		w.selected = ""
		return true
	}
	if act == "restore" || act == "export" {
		w.policyAction(act, editRequest{})
		return true
	}
	if act != "toggle" && act != "delete" && act != "edit" {
		return false
	}
	e, ok := w.chosen()
	if !ok || e.fw == nil || w.busy || w.snap.Policy.Checked == 0 || !e.fw.canChange() || e.fw.identical != 1 {
		return true
	}
	r := e.fw
	if act == "edit" {
		w.edit = &editor{rule: *r, fields: fieldsFor(r.firewallRule)}
		w.edit.selectField(0)
		return true
	}
	req := editRequest{ID: r.id, Field: "Enabled", Value: "Enable"}
	if r.Enabled == -1 {
		req.Value = "Disable"
	}
	if act == "delete" {
		if r.sameName != 1 {
			return true
		}
		req.Field = "Delete"
		req.Value = ""
	}
	if _, err := req.change(r.firewallRule); err != nil {
		w.notice = err.Error()
		return true
	}
	w.policyAction(act, req)
	return true
}
