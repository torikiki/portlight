package main

// Policy backup is explicitly separate from editing individual COM rules.
// The elevated process owns the file picker. It never accepts a path or
// a netsh operation from command line data.
import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func policyPicker(restore bool) (string, error) {
	file := make([]uint16, 2048)
	pattern := append(syscall.StringToUTF16("Windows Firewall policy (*.wfw)"), syscall.StringToUTF16("*.wfw")...)
	pattern = append(pattern, 0)
	title, fn := "Export firewall policy to a new file", "GetSaveFileNameW"
	flags := uint32(0x80000 | 0x800 | 0x4 | 0x8 | 0x100000 | 0x2000000)
	if restore {
		title, fn = "Choose a trusted firewall backup", "GetOpenFileNameW"
		flags |= 0x1000
	} else {
		copy(file, syscall.StringToUTF16("Portlight-"+time.Now().Format("20060102-150405")+".wfw"))
	}
	dlg := fileBox{Filter: &pattern[0], Index: 1, File: &file[0], MaxFile: uint32(len(file)), Title: wide(title), Flags: flags, DefExt: wide("wfw")}
	dlg.Size = uint32(unsafe.Sizeof(dlg))
	dll := systemDLL("comdlg32.dll")
	ok, _, _ := dll.NewProc(fn).Call(uintptr(unsafe.Pointer(&dlg)))
	if ok == 0 {
		code, _, _ := dll.NewProc("CommDlgExtendedError").Call()
		if code != 0 {
			return "", fmt.Errorf("File selection failed (0x%X).", code)
		}
		return "", nil
	}
	p := syscall.UTF16ToString(file)
	if !plain(p) || !filepath.IsAbs(p) || !fixed(p) || filepath.Clean(p) != p || !strings.EqualFold(filepath.Ext(p), ".wfw") || strings.ContainsAny(p[3:], ":*?\"<>|%") || len(p) > 230 {
		return "", errors.New("Choose a short .wfw path on a local fixed drive.")
	}
	return p, nil
}
func runPolicy(restore bool, path string) error {
	op := "export"
	if restore {
		op = "import"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(systemDir, "netsh.exe"), "advfirewall", op, path)
	cmd.Dir = systemDir
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("Windows firewall %s failed (%v). Inspect the active policy.", op, err)
	}
	return nil
}
func backupDigest(path string) (string, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 {
		return "", errors.New("A readable, non-empty local policy file is required.")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
func exportPolicy(path string) error {
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return errors.New("Choose a new backup filename. Existing files are kept intact.")
	}
	if err := runPolicy(false, path); err != nil {
		return err
	}
	_, err := backupDigest(path)
	return err
}
func backupHelper(restore bool) int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hr, _, _ := coInit.Call(0, 2)
	if !failed(hr) {
		defer coEnd.Call()
	}
	path, err := policyPicker(restore)
	if err != nil {
		box(err.Error(), 16)
		return 1
	}
	if path == "" {
		return 2
	}
	if !restore {
		if err := exportPolicy(path); err != nil {
			box(err.Error(), 16)
			return 1
		}
		box("Windows firewall policy exported. Keep this file private.\n\n"+path, 64)
		return 0
	}
	fingerprint, err := backupDigest(path)
	if err != nil {
		box(err.Error(), 16)
		return 1
	}
	recovery := filepath.Join(filepath.Dir(path), "Before-restore-"+time.Now().Format("20060102-150405")+".wfw")
	warning := "Replace the current local Windows firewall policy?\n\n" + path + "\n\nThis imports rules AND profile settings. It can remove existing rules, expose services or interrupt remote access. Use only a trusted backup on the local PC.\n\nPortlight will first save the current policy to\n" + recovery + "\n\nContinue?"
	if box(warning, 0x134) != 6 {
		return 2
	}
	if err = exportPolicy(recovery); err != nil {
		box("Could not save the recovery copy. Restore cancelled.\n"+err.Error(), 16)
		return 1
	}
	if check, err := backupDigest(path); err != nil || check != fingerprint {
		box("Backup changed during review. Restore cancelled.", 16)
		return 1
	}
	if err := runPolicy(true, path); err != nil {
		box(err.Error()+"\n\nRecovery copy\n"+recovery, 16)
		return 1
	}
	box("Windows reported a successful import. Check the refreshed rules and network access.\n\nPrevious policy\n"+recovery, 64)
	return 0
}
