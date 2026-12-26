package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"
)

// A group action is a frozen list of specific local TCP sessions. Never
// discover additional targets by app or IP after the user clicks the button.
type disconnectPlan struct {
	owner   [32]byte
	targets []connectionRequest
}

// Compact the list for one UAC prompt. Even at this limit the argument is
// under 27 KiB of ASCII. Never split the request or silently truncate it.
const maxGroupTargets = 2000

func groupTargets(e entry) disconnectPlan {
	var p disconnectPlan
	if !e.group() {
		return p
	}
	p.owner = sha256.Sum256([]byte(appGroupKey(e.rows[0])))
	for _, r := range e.rows {
		if r.Proto != "TCP" || connectionKey(r) != e.id {
			return disconnectPlan{}
		}
		q := requestFor("disconnect", r)
		if r.State == "Established" && q.valid() {
			p.targets = append(p.targets, q)
		}
	}
	return p
}
func (p disconnectPlan) stamp() string {
	digest := sha256.Sum256([]byte(p.encode()))
	return string(digest[:])
}
func (p disconnectPlan) valid() bool {
	if len(p.targets) == 0 || len(p.targets) > maxGroupTargets {
		return false
	}
	first := p.targets[0]
	seen := map[connectionRequest]bool{}
	for _, q := range p.targets {
		if !q.valid() || q.Op != "disconnect" || q.Remote != first.Remote || q.Peer != first.Peer || seen[q] {
			return false
		}
		seen[q] = true
	}
	return true
}

// Shared owner fingerprint, remote address and port, then PID, IPv4 and
// local port for each member. No file names or display text in the payload.
func (p disconnectPlan) encode() string {
	if !p.valid() {
		return ""
	}
	b := make([]byte, 0, 38+10*len(p.targets))
	b = append(b, p.owner[:]...)
	first := p.targets[0]
	b = append(b, netip.MustParseAddr(first.Remote).AsSlice()...)
	b = binary.BigEndian.AppendUint16(b, first.Peer)
	for _, q := range p.targets {
		b = binary.BigEndian.AppendUint32(b, q.PID)
		b = append(b, netip.MustParseAddr(q.Local).AsSlice()...)
		b = binary.BigEndian.AppendUint16(b, q.Port)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func decodePlan(arg string) (disconnectPlan, bool) {
	var p disconnectPlan
	if len(arg) > base64.RawURLEncoding.EncodedLen(38+10*maxGroupTargets) {
		return p, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(arg)
	if err != nil || len(b) < 48 || (len(b)-38)%10 != 0 {
		return p, false
	}
	copy(p.owner[:], b[:32])
	remote := netip.AddrFrom4([4]byte(b[32:36])).String()
	peer := binary.BigEndian.Uint16(b[36:38])
	for b = b[38:]; len(b) > 0; b = b[10:] {
		p.targets = append(p.targets, connectionRequest{Op: "disconnect", PID: binary.BigEndian.Uint32(b), Local: netip.AddrFrom4([4]byte(b[4:8])).String(), Port: binary.BigEndian.Uint16(b[8:]), Remote: remote, Peer: peer})
	}
	return p, p.valid()
}

// An unresolved owner is restricted to that one PID. A known path must
// match even if the same PID and endpoints are reused by another program.
func (p disconnectPlan) owns(pid uint32, path string) bool {
	for _, v := range []string{"", path} {
		key := appGroupKey(endpoint{Path: v, PID: pid})
		if sha256.Sum256([]byte(key)) == p.owner {
			return true
		}
	}
	return false
}

type reviewedSocket struct {
	q    connectionRequest
	path string
}

func (p disconnectPlan) review(rows []endpoint, lookupProcess func(uint32) string) []reviewedSocket {
	if !p.valid() {
		return nil
	}
	present := make(map[connectionRequest]bool, len(rows))
	for _, r := range rows {
		if r.Proto == "TCP" && r.State == "Established" {
			present[requestFor("disconnect", r)] = true
		}
	}
	var out []reviewedSocket
	names := map[uint32]string{}
	for _, q := range p.targets {
		if !present[q] {
			continue
		}
		name, ok := names[q.PID]
		if !ok {
			name = lookupProcess(q.PID)
			names[q.PID] = name
		}
		if p.owns(q.PID, name) {
			out = append(out, reviewedSocket{q, name})
		}
	}
	return out
}
func groupPrompt(list []reviewedSocket, total int) string {
	if len(list) == 0 {
		return ""
	}
	one := list[0]
	name := safeString(one.path)
	if name == "" {
		name = fmt.Sprintf("PID %d  ·  Path unavailable", one.q.PID)
	}
	pids := map[uint32]bool{}
	for _, r := range list {
		pids[r.q.PID] = true
	}
	scope := countNoun(len(pids), "process", "processes")
	if len(pids) == 1 && one.path != "" {
		scope = fmt.Sprintf("PID %d", one.q.PID)
	}
	return fmt.Sprintf("Disconnect %d of %d selected TCP sessions?\n\n%s\n%s\nRemote    %s\n\nOnly the confirmed sessions that still match will be closed. This may interrupt transfers. The app can reconnect. No firewall rule will be created.", len(list), total, name, scope, targetText(one.q.Remote, one.q.Peer))
}

// Called only with the list reviewed in the elevated confirmation. Never
// retry a failed close on a replacement socket.
func finishGroup(list []reviewedSocket, current func(reviewedSocket) bool, closeOne func(connectionRequest) bool) (closed, failed int) {
	for _, r := range list {
		if !current(r) {
			continue
		}
		if closeOne(r.q) {
			closed++
		} else {
			failed++
		}
	}
	return
}
