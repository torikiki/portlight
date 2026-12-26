package main

// Windows Firewall automation through IDispatch. No command interpreter,
// writable policy database, PowerShell profile or external rule file.
import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

type guid = syscall.GUID

var (
	ole         = systemDLL("ole32.dll")
	auto        = systemDLL("oleaut32.dll")
	coInit      = ole.NewProc("CoInitializeEx")
	coEnd       = ole.NewProc("CoUninitialize")
	coCreate    = ole.NewProc("CoCreateInstance")
	allocStr    = auto.NewProc("SysAllocString")
	strLen      = auto.NewProc("SysStringLen")
	clear       = auto.NewProc("VariantClear")
	iidDispatch = guid{Data1: 0x20400, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
	iidEnum     = guid{Data1: 0x20404, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
	clsPolicy   = guid{Data1: 0xe2b3c97f, Data2: 0x6ae1, Data3: 0x41ac, Data4: [8]byte{0x81, 0x7a, 0xf6, 0xf9, 0x21, 0x66, 0xd7, 0xdd}}
	clsRule     = guid{Data1: 0x2c5bc43e, Data2: 0x3369, Data3: 0x4c33, Data4: [8]byte{0xab, 0x0c, 0xbe, 0x94, 0x69, 0x67, 0x7a, 0xf4}}
	nullGUID    guid
)

type object struct{ vt *[7]uintptr }
type variant struct {
	kind  uint16
	pad   [3]uint16
	val   uintptr
	extra uintptr
}
type dispatchParams struct {
	args         *variant
	names        *int32
	count, named uint32
}

func failed(hr uintptr) bool              { return int32(hr) < 0 }
func hrErr(what string, hr uintptr) error { return fmt.Errorf("%s (0x%08X)", what, uint32(hr)) }
func (o *object) release()                { syscall.SyscallN(o.vt[2], uintptr(unsafe.Pointer(o))) }
func (v *variant) free()                  { clear.Call(uintptr(unsafe.Pointer(v))) }

// Read the pointer member of a native VARIANT union only for pointer-valued tags.
// These point to COM-owned allocations, never to the Go heap.
func (v *variant) ptr() unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&v.val)) }
func (v *variant) text() string {
	if v.kind != 8 || v.val == 0 {
		return ""
	}
	n, _, _ := strLen.Call(v.val)
	return syscall.UTF16ToString(unsafe.Slice((*uint16)(v.ptr()), int(n)))
}
func makeObject(id *guid) (*object, error) {
	var o *object
	hr, _, _ := coCreate.Call(uintptr(unsafe.Pointer(id)), 0, 1, uintptr(unsafe.Pointer(&iidDispatch)), uintptr(unsafe.Pointer(&o)))
	if failed(hr) || o == nil {
		return nil, hrErr("Create firewall object", hr)
	}
	return o, nil
}
func (o *object) call(name string, flags uintptr, arg any) (variant, error) {
	var result variant
	id := int32(-4) // DISPID_NEWENUM
	if name != "_NewEnum" {
		label := wide(name)
		hr, _, _ := syscall.SyscallN(o.vt[5], uintptr(unsafe.Pointer(o)), uintptr(unsafe.Pointer(&nullGUID)), uintptr(unsafe.Pointer(&label)), 1, 0x400, uintptr(unsafe.Pointer(&id)))
		if failed(hr) {
			return result, hrErr(name, hr)
		}
	}
	var dp dispatchParams
	var a variant
	if arg != nil {
		switch x := arg.(type) {
		case int:
			a.kind = 3
			a.val = uintptr(x)
		case bool:
			a.kind = 11
			if x {
				a.val = 65535
			}
		case string:
			a.kind = 8
			a.val, _, _ = allocStr.Call(uintptr(unsafe.Pointer(wide(x))))
			if a.val == 0 {
				return result, errors.New("cannot allocate automation string")
			}
			defer a.free()
		case *object:
			a.kind = 9
			a.val = uintptr(unsafe.Pointer(x))
		default:
			return result, errors.New("invalid automation argument")
		}
		dp.args = &a
		dp.count = 1
	}
	put := int32(-3)
	if flags == 4 {
		dp.names = &put
		dp.named = 1
	}
	var bad uint32
	hr, _, _ := syscall.SyscallN(o.vt[6], uintptr(unsafe.Pointer(o)), uintptr(id), uintptr(unsafe.Pointer(&nullGUID)), 0x400, flags, uintptr(unsafe.Pointer(&dp)), uintptr(unsafe.Pointer(&result)), 0, uintptr(unsafe.Pointer(&bad)))
	runtime.KeepAlive(arg)
	if failed(hr) {
		result.free()
		return variant{}, hrErr(name, hr)
	}
	return result, nil
}
func (o *object) get(name string) string {
	v, err := o.call(name, 2, nil)
	if err != nil {
		return ""
	}
	defer v.free()
	return v.text()
}
func (o *object) number(name string, arg any) int {
	v, err := o.call(name, 2, arg)
	if err != nil {
		return -999
	}
	defer v.free()
	if v.kind == 11 {
		return int(int16(v.val))
	}
	if v.kind != 3 && v.kind != 22 {
		return -999
	}
	return int(int32(v.val))
}
func (o *object) dispatch(name string, flags uintptr, arg any) (*object, error) {
	v, err := o.call(name, flags, arg)
	if err != nil {
		return nil, err
	}
	if v.kind != 9 || v.val == 0 {
		v.free()
		return nil, fmt.Errorf("no %s object", name)
	}
	return (*object)(v.ptr()), nil // ownership passes to caller
}
func firewall(fn func(*object, *object) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hr, _, _ := coInit.Call(0, 0)
	if failed(hr) {
		return hrErr("COM initialization", hr)
	}
	defer coEnd.Call()
	p, err := makeObject(&clsPolicy)
	if err != nil {
		return err
	}
	defer p.release()
	rules, err := p.dispatch("Rules", 2, nil)
	if err != nil {
		return err
	}
	defer rules.release()
	return fn(p, rules)
}
func readRule(o *object) (rule, bool) {
	name := o.get("Name")
	if !strings.HasPrefix(name, "Portlight - ") || o.get("Description") != marker || o.number("Direction", nil) != 2 || o.number("Action", nil) != 0 {
		return rule{}, false
	}
	p := o.get("ApplicationName")
	ip := o.get("RemoteAddresses")
	if ip == "*" {
		ip = ""
	} else {
		ip = strings.TrimSuffix(ip, "/255.255.255.255")
		if prefix, err := netip.ParsePrefix(ip); err == nil && prefix.Bits() == prefix.Addr().BitLen() {
			ip = prefix.Addr().String()
		}
		if addr, err := netip.ParseAddr(ip); err == nil {
			ip = addr.String()
		}
	}
	proto := o.number("Protocol", nil)
	var tcp uint16
	switch proto {
	case 6:
		port, err := strconv.ParseUint(o.get("RemotePorts"), 10, 16)
		if err != nil || port == 0 {
			return rule{}, false
		}
		tcp = uint16(port)
		if p == "*" {
			p = ""
		}
	case 256:
	default:
		return rule{}, false
	}
	c := change{"remove", p, ip, tcp}
	if c.valid() != nil || name != c.key() {
		return rule{}, false
	}
	return rule{p, ip, o.number("Enabled", nil) == -1, tcp}, true
}
func eachRule(rules *object, visit func(*object)) error {
	v, err := rules.call("_NewEnum", 2, nil)
	if err != nil {
		return err
	}
	defer v.free()
	if (v.kind != 13 && v.kind != 9) || v.val == 0 {
		return errors.New("no firewall enumerator")
	}
	obj := (*object)(v.ptr())
	var en *object
	hr, _, _ := syscall.SyscallN(obj.vt[0], v.val, uintptr(unsafe.Pointer(&iidEnum)), uintptr(unsafe.Pointer(&en)))
	if failed(hr) || en == nil {
		return hrErr("IEnumVARIANT", hr)
	}
	defer en.release()

	for {
		var item variant
		var count uint32
		hr, _, _ = syscall.SyscallN(en.vt[3], uintptr(unsafe.Pointer(en)), 1, uintptr(unsafe.Pointer(&item)), uintptr(unsafe.Pointer(&count)))
		if failed(hr) {
			return hrErr("Read rules", hr)
		}
		if count == 0 {
			break
		}
		if item.kind == 9 && item.val != 0 {
			visit((*object)(item.ptr()))
		}
		item.free()
	}
	return nil
}
func listRules(rules *object) ([]rule, error) {
	var found []rule
	err := eachRule(rules, func(o *object) {
		if r, ok := readRule(o); ok {
			found = append(found, r)
		}
	})
	return found, err
}
func (windowsHost) readPolicy() (policy, error) {
	var out policy
	err := firewall(func(p, rules *object) error {
		active := p.number("CurrentProfileTypes", nil)
		if active <= 0 {
			out.Warning = "Could not verify the active firewall profile."
		}
		for _, bit := range []int{1, 2, 4} {
			if active > 0 && active&bit != 0 && p.number("FirewallEnabled", bit) != -1 {
				out.Warning = "Firewall off or unavailable on at least one active profile. Blocks may not apply."
			}
		}
		if p.number("LocalPolicyModifyState", nil) > 0 {
			out.Warning += " Managed settings may override local firewall rules."
		}
		var items []firewallRule
		err := eachRule(rules, func(o *object) {
			v := readFull(o)
			if v.Managed {
				if r, ok := readRule(o); ok {
					out.Rules = append(out.Rules, r)
				}
			}
			items = append(items, v)
		})
		if err == nil {
			out.Catalog = buildCatalog(items)
		}
		return err
	})
	return out, err
}
func editRule(c change) error {
	if err := c.valid(); err != nil {
		return err
	}
	return firewall(func(p, rules *object) error {
		name := c.key()
		all, err := listRules(rules)
		if err != nil {
			return err
		}
		found := false
		for _, r := range all {
			if r.key() == name {
				found = true
			}
		}
		count, err := namedCount(rules, name)
		if err != nil {
			return err
		}
		if count > 1 || count == 1 && !found {
			return errors.New("Ambiguous rule name. No changes made.")
		}
		if c.Action == "remove" {
			if !found {
				return errors.New("no matching Portlight block")
			}
			v, err := rules.call("Remove", 1, name)
			v.free()
			if err != nil {
				return err
			}
		} else {
			if found {
				return errors.New("this block already exists")
			}
			o, err := makeObject(&clsRule)
			if err != nil {
				return err
			}
			defer o.release()
			for _, prop := range c.properties() {
				v, err := o.call(prop.k, 4, prop.v)
				v.free()
				if err != nil {
					return err
				}
			}
			v, err := rules.call("Add", 1, o)
			v.free()
			if err != nil {
				return err
			}
		}
		check, err := listRules(rules)
		if err != nil {
			return err
		}
		for _, r := range check {
			if r.key() == name {
				if c.Action == "block" && r.Enabled {
					return nil
				}
				return errors.New("unexpected rule state. Check Windows Firewall outbound rules")
			}
		}
		if c.Action == "remove" {
			return nil
		}
		return errors.New("could not verify the new rule. Check Windows Firewall outbound rules")
	})
}
