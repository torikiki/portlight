package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

func readFull(o *object) firewallRule {
	r := firewallRule{Name: o.get("Name"), Description: o.get("Description"), Path: o.get("ApplicationName"), Service: o.get("ServiceName"), Group: o.get("Grouping"), Package: o.get("LocalAppPackageId"), Interfaces: o.get("InterfaceTypes"), Local: o.get("LocalAddresses"), Remote: o.get("RemoteAddresses"), Direction: o.number("Direction", nil), Protocol: o.number("Protocol", nil), Action: o.number("Action", nil), Profiles: o.number("Profiles", nil), Enabled: o.number("Enabled", nil)}
	r.Display = friendlyName(r.Name)
	switch r.Protocol {
	case 6, 17:
		r.LocalPorts = o.get("LocalPorts")
		r.RemotePorts = o.get("RemotePorts")
	case 1, 58:
		r.ICMP = o.get("IcmpTypesAndCodes")
	}
	if strings.HasPrefix(r.Name, "Portlight - ") {
		_, r.Managed = readRule(o)
	}
	if ownedLock(r) {
		r.Managed = true
	}
	return r
}
func namedCount(rules *object, name string) (int, error) {
	n := 0
	err := eachRule(rules, func(o *object) {
		if strings.EqualFold(name, o.get("Name")) {
			n++
		}
	})
	return n, err
}

// Hold a reference to the enumerated COM object. Never edit by a display
// name alone. Only Remove takes a name, so it requires an extra uniqueness check.
func selectedRule(rules *object, id string) (*object, firewallRule, error) {
	var found *object
	var row firewallRule
	hits := 0
	err := eachRule(rules, func(o *object) {
		r := readFull(o)
		if r.fingerprint() != id {
			return
		}
		hits++
		if found == nil {
			syscall.SyscallN(o.vt[1], uintptr(unsafe.Pointer(o)))
			found = o
			row = r
		}
	})
	if err != nil || hits != 1 {
		if found != nil {
			found.release()
		}
		if err == nil {
			err = errors.New("The rule changed, disappeared or has identical copies. Refresh Rules.")
		}
		return nil, firewallRule{}, err
	}
	return found, row, nil
}
func sendEdit(q editRequest) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(q)
	if err != nil {
		return err
	}
	return elevate(exe, "--manage "+base64.RawURLEncoding.EncodeToString(raw))
}
func manageHelper(arg string) int {
	data, err := base64.RawURLEncoding.DecodeString(arg)
	var q editRequest
	if err != nil || len(data) > 8192 || json.Unmarshal(data, &q) != nil || len(q.ID) != 64 {
		return 1
	}
	cancelled := false
	err = firewall(func(p, rules *object) error {
		obj, before, err := selectedRule(rules, q.ID)
		if err != nil {
			return err
		}
		obj.release()
		prop, err := q.change(before)
		if err != nil {
			return err
		}
		extra := ""
		if before.caution() {
			extra = "\n\nPossible Windows or service rule. Changing it may disrupt system features."
		}
		if q.Field == "Delete" {
			extra += "\n\nThis removes the rule permanently. Export a backup first if you need to undo this."
		}
		if p.number("LocalPolicyModifyState", nil) > 0 {
			extra += "\n\nManaged policy may override local changes."
		}
		if box(q.summary(before)+"\n\n"+before.description()+extra+"\n\nThis change takes effect immediately and may affect network access.", 0x134) != 6 {
			cancelled = true
			return nil
		}
		current, r, err := selectedRule(rules, q.ID)
		if err != nil {
			return err
		}
		defer current.release()
		if _, err = q.change(r); err != nil {
			return err
		}
		if q.Field == "Delete" {
			count, err := namedCount(rules, r.Name)
			if err != nil {
				return err
			}
			if count != 1 {
				return errors.New("Another rule shares this name. Deletion cancelled.")
			}
			ret, err := rules.call("Remove", 1, r.Name)
			ret.free()
			if err != nil {
				return err
			}
			n, err := namedCount(rules, r.Name)
			if err != nil {
				return err
			}
			if n != 0 {
				return errors.New("Deletion could not be verified. Refresh Rules.")
			}
			return nil
		}
		ret, err := current.call(prop.k, 4, prop.v)
		ret.free()
		if err != nil {
			return fmt.Errorf("Windows declined this change. The rule may be managed or restricted.\n%w", err)
		}
		after := readFull(current)
		if !q.applied(after, prop) || after.fingerprint() == q.ID {
			return errors.New("Windows returned an unexpected value. Review the refreshed rule before repeating the change.")
		}
		present, old := false, false
		expected := after.fingerprint()
		err = eachRule(rules, func(o *object) {
			if !strings.EqualFold(o.get("Name"), before.Name) {
				return
			}
			hash := readFull(o).fingerprint()
			if hash == q.ID {
				old = true
			}
			if hash == expected {
				present = true
			}
		})
		if err != nil {
			return err
		}
		if !present || old {
			return errors.New("The updated rule could not be confirmed. Refresh and review Windows policy.")
		}
		return nil
	})
	if err != nil {
		box(err.Error(), 16)
		return 1
	}
	if cancelled {
		return 2
	}
	return 0
}

var resourceModule = sync.OnceValue(func() uintptr {
	dll, _, _ := kernel.NewProc("LoadLibraryExW").Call(uintptr(unsafe.Pointer(wide(systemDir+"\\FirewallAPI.dll"))), 0, 0x22)
	return dll
})

func friendlyName(raw string) string {
	id := firewallResourceID(raw)
	if id == 0 {
		return ""
	}
	mod := resourceModule()
	if mod == 0 {
		return ""
	}
	var out [1024]uint16
	n, _, _ := user.NewProc("LoadStringW").Call(mod, uintptr(id), uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)))
	if n == 0 || n >= uintptr(len(out)) {
		return ""
	}
	return safeString(syscall.UTF16ToString(out[:n]))
}
