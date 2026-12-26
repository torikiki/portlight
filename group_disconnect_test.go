package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestDisconnectPlanSnapshot(t *testing.T) {
	p := panel{tab: 1, snap: groupDemo(), query: "8.8.8.8"}
	p.connections()
	plan := groupTargets(p.rows[0])
	if len(plan.targets) != 3 {
		t.Fatal(plan)
	}
	b := plan.encode()
	other, ok := decodePlan(b)
	if !ok || !reflect.DeepEqual(other, plan) {
		t.Fatal(other)
	}
	exe := p.rows[0].path
	live := append([]endpoint(nil), p.rows[0].rows...)
	name := func(pid uint32) string { return exe }
	all := plan.review(live, name)
	if len(all) != 3 || !strings.Contains(groupPrompt(all, 3), "8.8.8.8:443") || !strings.Contains(groupPrompt(all, 3), "2 processes") {
		t.Fatal(all)
	}
	// No new socket created while the prompt is open may enter the plan.
	replacement := live[0]
	replacement.Port += 3
	live = append(live, replacement)
	live[0].State = "Closing"
	filtered := plan.review(live, func(pid uint32) string {
		if pid == live[2].PID {
			return "D:\\Other\\msedge.exe"
		}
		return exe
	})
	if len(filtered) != 1 || filtered[0].q.Port != live[1].Port {
		t.Fatal(filtered)
	}
	if len(plan.review(live, func(uint32) string { return "" })) != 0 {
		t.Fatal("lost owner must not downgrade to PID only")
	}
	var attempts []connectionRequest
	closed, failed := finishGroup(all, func(r reviewedSocket) bool { return r.q.matches(live) }, func(q connectionRequest) bool {
		attempts = append(attempts, q)
		return len(attempts) == 1
	})
	if failed != 1 || closed != 1 || !reflect.DeepEqual(attempts, plan.targets[1:]) {
		t.Fatal(attempts, closed, failed)
	}
}
func TestDisconnectEligibility(t *testing.T) {
	p := panel{tab: 1, snap: groupDemo(), query: "13.107.42.12"}
	p.connections()
	if n := len(groupTargets(p.rows[0]).targets); n != 3 {
		t.Errorf("%d eligible", n)
	}
	p.snap = samplePID()
	p.query = "203.0.113.11"
	p.connections()
	e := p.rows[0]
	if !e.group() {
		t.Fatal(e)
	}
	plan := groupTargets(e)
	if len(plan.targets) != 2 || !plan.owns(4720, "C:\\Demo.exe") || plan.owns(4721, "") {
		t.Fatal("unknown PID isolation")
	}
	for i := range p.snap.Live {
		p.snap.Live[i].Remote = "2001:db8::1"
		p.snap.Live[i].Local = "2001:db8::2"
	}
	p.query = "PID 4720"
	p.connections()
	if len(p.rows) != 1 || len(p.rows[0].rows) != 5 || groupTargets(p.rows[0]).valid() {
		t.Fatal("IPv6 group support")
	}
	p.width, p.height, p.selected = 888, 503, p.rows[0].id
	p.draw(&preview{})
	for _, h := range p.hits {
		if strings.HasPrefix(h.action, "disconnect") || h.action == "endpoint" {
			t.Fatal("unsafe control", h)
		}
	}
}
func TestPlanBounds(t *testing.T) {
	p := panel{tab: 1, snap: groupDemo()}
	p.connections()
	plan := groupTargets(p.rows[0])
	for _, arg := range []string{"", "%", "abcd", plan.encode()[:15], plan.encode() + "A", strings.Repeat("a", 30000)} {
		if _, ok := decodePlan(arg); ok {
			t.Error("malformed input")
		}
	}
	a := plan.targets[0]
	for _, change := range []func(*connectionRequest){
		func(q *connectionRequest) { q.PID = 0 }, func(q *connectionRequest) { q.Peer++ },
		func(q *connectionRequest) { q.Remote = "1.1.1.2" }, func(q *connectionRequest) { q.Port = 0 }, func(q *connectionRequest) { q.Local = "127.0.0.1" }, func(q *connectionRequest) { q.Op = "endpoint" }, func(q *connectionRequest) { *q = a },
	} {
		b := a
		b.Port++
		change(&b)
		plan.targets = []connectionRequest{a, b}
		if plan.encode() != "" {
			t.Fatal("invalid request accepted", b)
		}
	}
	plan.targets = nil
	for i := 0; i < maxGroupTargets; i++ {
		a.Port = uint16(i + 1)
		plan.targets = append(plan.targets, a)
	}
	encoded := plan.encode()
	if v, ok := decodePlan(encoded); !ok || len(encoded) > 27000 || len(v.targets) != maxGroupTargets {
		t.Fatal("plan size")
	}
	a.Port++
	plan.targets = append(plan.targets, a)
	if plan.encode() != "" {
		t.Fatal("plan truncated")
	}
}
