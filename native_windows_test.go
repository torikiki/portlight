package main

import (
	"os"
	"testing"
)

// These Windows-only smoke tests read local state and make no rule changes.
func TestNativeTables(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		for _, udp := range []bool{false, true} {
			if _, err := table(v6, udp); err != nil {
				t.Errorf("v6=%v UDP=%v: %v", v6, udp, err)
			}
		}
	}
	if processName(uint32(os.Getpid())) == "" {
		t.Error("could not resolve our own process")
	}
	if _, err := counters(); err != nil {
		t.Error(err)
	}
}
func TestNativeFirewallRead(t *testing.T) {
	p, err := (windowsHost{}).readPolicy()
	if err != nil {
		t.Fatal(err)
	}
	t.Log("Windows rules", len(p.Catalog), "Portlight blocks", len(p.Rules))
	if len(p.Catalog) < len(p.Rules) {
		t.Error("missing Windows rules")
	}
	if p.Warning != "" {
		t.Log(p.Warning)
	}
}

func TestNativeObservations(t *testing.T) {
	t.Log("Service PIDs", len(serviceNames()))
	file, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if v := embeddedSignature(file); v.Status == "" {
		t.Error("empty verification result")
	} else {
		t.Log("Test executable", v)
	}
	for _, name := range []string{"\\kernel32.dll", "\\cmd.exe", "\\svchost.exe"} {
		t.Log(name, embeddedSignature(systemDir+name))
	}
	for _, six := range []bool{false, true} {
		rows, err := table(six, false)
		if err != nil {
			t.Error(err)
			continue
		}
		for _, row := range rows {
			if _, _, ok := statsRow(row); !ok {
				continue
			}
			_, on, ok := readTCP(row)
			t.Log("Counter readable", ok, "enabled", on, "direction", directionNames[tcpDirection(row)])
			break
		}
	}
}
