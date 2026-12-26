package main

import (
	"fmt"
	"os"
	"unsafe"
)

func (w *window) disconnectGroup(stamp string) {
	if w.ask || w.tab != 1 || w.busy || w.individual {
		return
	}
	e, ok := w.chosen()
	if !ok {
		return
	}
	plan := groupTargets(e)
	if len(plan.targets) > maxGroupTargets {
		w.notice = "Too many sessions for one confirmation. Narrow the search and try again."
		return
	}
	if stamp != plan.stamp() {
		w.notice = "Connections changed. Review the current group and try again."
		return
	}
	payload := plan.encode()
	if payload == "" {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		w.notice = err.Error()
		return
	}
	w.busy = true
	go func() {
		err := elevate(exe, "--disconnect-group "+payload)
		msg := fmt.Sprintf("Disconnected %d of %d TCP sessions in this group. The app can reconnect.", len(plan.targets), len(e.rows))
		if err != nil {
			msg = err.Error()
		}
		w.finished <- completion{false, msg}
	}()
}

func disconnectGroupHelper(arg string) int {
	plan, ok := decodePlan(arg)
	if !ok {
		return 1
	}
	rows, err := table(false, false)
	if err != nil {
		return 5
	}
	reviewed := plan.review(rows, processName)
	if len(reviewed) == 0 {
		return 3
	}
	api := iphelper.NewProc("SetTcpEntry")
	if api.Find() != nil {
		return 5
	}
	if box(groupPrompt(reviewed, len(plan.targets)), 0x134) != 6 {
		return 2
	}
	closed, failed := finishGroup(reviewed, func(r reviewedSocket) bool {
		return processName(r.q.PID) == r.path && r.q.live()
	}, func(q connectionRequest) bool {
		row, ok := q.deleteRow()
		if !ok {
			return false
		}
		rc, _, _ := api.Call(uintptr(unsafe.Pointer(&row[0])))
		return rc == 0
	})
	if closed != len(plan.targets) {
		box(fmt.Sprintf("Disconnected    %d\nChanged or unavailable    %d\nWindows errors    %d\n\nThe application can reconnect. Review the refreshed Connections tab.", closed, len(plan.targets)-closed-failed, failed), 48)
		return 7
	}
	return 0
}
