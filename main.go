package main

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

type platform interface {
	collect() ([]endpoint, map[uint64]traffic, string, []socketTable)
	readPolicy() (policy, error)
	apply(change) error
	choose() (string, error)
	alert([]record)
}
type service struct {
	sync.Mutex
	monitor
	sys        platform
	cancelDNS  context.CancelFunc
	measure    func([]endpoint) map[endpoint]traffic
	samples    sampler
	generation uint64

	busy, checking, refreshAgain bool
}

func (s *service) refresh() {
	s.Lock()
	if s.checking || s.busy {
		if s.checking {
			s.refreshAgain = true
		}
		s.Unlock()
		return
	}
	s.checking = true
	s.Unlock()
	p, err := s.sys.readPolicy()
	s.Lock()
	defer s.Unlock()
	s.checking = false
	if s.refreshAgain {
		s.refreshAgain = false
		go s.refresh()
	}
	s.Policy.Revision++
	p.Revision = s.Policy.Revision
	if err != nil {
		s.Policy.Warning = "Cannot refresh Windows Firewall. " + err.Error()
		s.Policy.Checked = 0
		return
	}
	p.Checked = time.Now().Unix()
	s.Policy = p
}
func (s *service) sample() {
	rows, counters, trouble, unread := s.sys.collect()
	s.Lock()
	fn, gen := s.measure, s.generation
	s.Unlock()
	var counts map[endpoint]traffic
	if fn != nil {
		counts = fn(rows)
	}
	s.Lock()
	now := time.Now()
	if gen == s.generation {
		s.Rates = s.samples.rates(now, counts)
	}
	fresh := s.update(now, rows, counters, trouble, unread...)
	show := s.Notify
	s.Unlock()
	if show && len(fresh) > 0 {
		s.sys.alert(fresh)
	}
}
func (s *service) run(stop <-chan struct{}) {
	s.sample()
	go s.refresh()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	f := time.NewTicker(30 * time.Second)
	defer f.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			s.sample()
		case <-f.C:
			go s.refresh()
		}
	}
}
func (s *service) permitted(c change) bool {
	if c.valid() != nil {
		return false
	}
	if c.Action == "remove" {
		for _, r := range s.Policy.Rules {
			if strings.EqualFold(r.Path, c.Path) && r.IP == c.IP && r.TCP == c.TCP {
				return true
			}
		}
		return false
	}
	match := func(e endpoint) bool {
		if c.TCP != 0 {
			return e.Path == c.Path && e.Proto == "TCP" && e.Remote == c.IP && e.Peer == c.TCP
		}
		return e.Path == c.Path && (c.IP == "" || e.Remote == c.IP)
	}
	for _, e := range s.Live {
		if match(e) {
			return true
		}
	}
	for _, list := range [][]record{s.Events, s.Alerts} {
		for _, e := range list {
			if match(e.endpoint) {
				return true
			}
		}
	}
	return false
}
func (s *service) action(c change) error {
	s.Lock()
	if s.busy || s.checking {
		s.Unlock()
		return fmt.Errorf("Firewall busy. Try again shortly.")
	}
	if c.Action != "choose" && !s.permitted(c) {
		s.Unlock()
		return fmt.Errorf("No matching supported program or rule. Refresh and retry.")
	}
	s.busy = true
	s.Unlock()
	defer func() { s.Lock(); s.busy = false; s.Unlock(); s.refresh() }()
	if c.Action == "choose" {
		path, err := s.sys.choose()
		if err != nil {
			return err
		}
		c = change{"block", path, "", 0}
		if err := c.valid(); err != nil {
			return err
		}
	}
	if c.Action == "block" && c.IP == "" && c.TCP == 0 && s.Policy.appBlocked(c.Path) {
		return fmt.Errorf("App already blocked. Review it in Firewall rules.")
	}
	return s.sys.apply(c)
}
