// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrets

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fakeProgramData gives a test a folder of the service with a config in it, all of it owned by Administrators.
func fakeProgramData(t *testing.T) (base, dir, file string) {
	t.Helper()
	base = t.TempDir()
	old := programData
	t.Cleanup(func() { programData = old })
	programData = func() (string, error) { return base, nil }
	dir = filepath.Join(base, "Besfort", "relay")
	file = filepath.Join(dir, "config.json")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Dir(dir), dir, file} {
		giveTo(t, path, sid(t, "S-1-5-32-544"))
	}
	return base, dir, file
}

func sid(t *testing.T, s string) *windows.SID {
	t.Helper()
	id, err := windows.StringToSid(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// junction makes a link to a folder, as anybody may.
func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// The service takes a config only when nobody but Administrators could have written it. The tests go
// through ReadFile and MakeFolder, because these decide whether anything is checked at all.
func TestConfigOfTheService(t *testing.T) {
	needAdmin(t)
	users := sid(t, "S-1-5-32-545") // the group of all users
	for _, c := range []struct {
		name          string
		change        func(t *testing.T, dir, file string)
		refused, make bool // what ReadFile and MakeFolder refuse
	}{
		{"a folder of an older version", func(t *testing.T, dir, _ string) { open(t, dir) }, false, false},
		{"a file that others can read", func(t *testing.T, _, file string) { open(t, file) }, false, false},
		{"a file of somebody else", func(t *testing.T, _, file string) { giveTo(t, file, users) }, true, false},
		{"a folder of somebody else", func(t *testing.T, dir, _ string) { giveTo(t, dir, users) }, true, true},
		{"a folder in one of somebody else", func(t *testing.T, dir, _ string) { giveTo(t, filepath.Dir(dir), users) }, true, true},
		{"a file that others can change", func(t *testing.T, _, file string) { allow(t, file, "D:P(A;;FA;;;BA)(A;;FW;;;BU)") }, true, false},
		{"a file that others can delete", func(t *testing.T, _, file string) { allow(t, file, "D:P(A;;FA;;;BA)(A;;SD;;;BU)") }, true, false},
		{"a file without a list of rights", func(t *testing.T, _, file string) { allow(t, file, "") }, true, false},
		// Every right but one of those that reading asks for. Deleting asks for it, too.
		{"a folder that Administrators can't open", func(t *testing.T, dir, _ string) {
			allow(t, dir, "D:P(A;;0x1f01f7;;;BA)")
			t.Cleanup(func() { allow(t, dir, "D:P(A;;FA;;;BA)") })
			if h, err := openForCheck(dir); !errors.Is(err, os.ErrPermission) {
				_ = windows.CloseHandle(h)
				t.Errorf("the folder can be opened: %v", err)
			}
		}, true, true},
		{"a link to another folder", func(t *testing.T, dir, _ string) {
			other := filepath.Join(t.TempDir(), "other")
			if err := os.Rename(dir, other); err != nil {
				t.Fatal(err)
			}
			junction(t, dir, other)
		}, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, dir, file := fakeProgramData(t)
			c.change(t, dir, file)
			b, err := ReadFile(file)
			if refused := err != nil && strings.Contains(err.Error(), "belongs to somebody else") && strings.Contains(err.Error(), "besfort init"); refused != c.refused || err == nil && string(b) != "{}" {
				t.Errorf("read %q, %v", b, err)
			}
			if err := MakeFolder(dir); (err != nil) != c.make {
				t.Errorf("make the folder: %v", err)
			}
			if c.make {
				return
			}
			if got := rightsOf(t, dir); strings.Contains(got, ";BU)") || !strings.Contains(got, "D:P") {
				t.Errorf("the folder is still open: %s", got)
			}
			if _, err := ReadFile(file + ".missing"); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a file that isn't there: %v", err)
			}
		})
	}
}

func TestMakeFolderCloses(t *testing.T) {
	needAdmin(t)
	_, dir, _ := fakeProgramData(t)
	open(t, dir)
	if err := MakeFolder(dir); err != nil {
		t.Fatal(err)
	}
	if got := rightsOf(t, dir); strings.Contains(got, ";BU)") || !strings.Contains(got, "D:P") {
		t.Errorf("the folder is still open: %s", got)
	}
}

// A secret of the service is only stored and deleted in folders of the service.
func TestSecretsBelowAnotherFolder(t *testing.T) {
	needAdmin(t)
	_, dir, _ := fakeProgramData(t)
	store, secret := dpapiStore{}, filepath.Join(dir, "secrets", "fw1.dpapi")
	if err := store.Set(t.Context(), "fw1", "made-up"); err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{filepath.Dir(dir), dir, filepath.Dir(secret)} {
		giveTo(t, folder, sid(t, "S-1-5-32-545"))
		for what, err := range map[string]error{"stored": store.Set(t.Context(), "fw2", "made-up"), "deleted": store.Delete(t.Context(), "fw1")} {
			if err == nil || !strings.Contains(err.Error(), "belongs to somebody else") {
				t.Errorf("%s although %s belongs to somebody else: %v", what, folder, err)
			}
		}
		giveTo(t, folder, sid(t, "S-1-5-32-544"))
	}
	if _, err := os.Stat(secret); err != nil {
		t.Error(err)
	}
	if err := store.Delete(t.Context(), "fw1"); err != nil {
		t.Error(err)
	}
	if err := os.RemoveAll(filepath.Dir(dir)); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(t.Context(), "fw1"); err != nil {
		t.Errorf("nothing was ever stored: %v", err)
	}
}

// Whatever the folder is called, it is the one of the service.
func TestWhichFolderIsTheService(t *testing.T) {
	needAdmin(t)
	base, dir, _ := fakeProgramData(t)
	elsewhere := t.TempDir()
	toBase, toDir := filepath.Join(elsewhere, "base"), filepath.Join(elsewhere, "dir")
	junction(t, toBase, base)
	junction(t, toDir, dir)
	is := func(path string) bool {
		t.Helper()
		p, err := forService(path)
		if err != nil || p != nil && p.dir != dir {
			t.Errorf("%s: %+v, %v", path, p, err)
		}
		return p != nil
	}
	for _, path := range []string{dir, strings.ToUpper(dir), dir + `\.`, filepath.ToSlash(dir), `\\?\` + dir, filepath.Join(toBase, "Besfort", "relay"), toDir} {
		if !is(path) {
			t.Errorf("%s is not taken for the folder of the service", path)
		}
	}
	if is(elsewhere) || is(base) {
		t.Error("another folder is taken for the one of the service")
	}
	if _, err := ReadFile(filepath.Join(elsewhere, "missing", "config.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a folder that isn't there: %v", err)
	}
	// Somebody takes the folder away for a moment.
	if err := os.RemoveAll(filepath.Join(base, "Besfort")); err != nil {
		t.Fatal(err)
	}
	if !is(dir) || is(elsewhere) {
		t.Error("without a folder the name decides")
	}
	if _, err := ReadFile(filepath.Join(dir, "config.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no folder: %v", err)
	}
}

// In another folder it only counts who made the file, however the path leads there.
func TestAnotherFolder(t *testing.T) {
	needAdmin(t)
	_, dir, _ := fakeProgramData(t)
	base := t.TempDir()
	other, link := filepath.Join(base, "other"), filepath.Join(base, "link")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	junction(t, link, other)
	for _, name := range []string{"mine", "theirs"} {
		if err := os.WriteFile(filepath.Join(other, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	giveTo(t, filepath.Join(other, "theirs"), sid(t, "S-1-5-32-545"))
	check := func() {
		t.Helper()
		for _, folder := range []string{other, link} {
			if b, err := ReadFile(filepath.Join(folder, "mine")); err != nil || string(b) != "{}" {
				t.Errorf("a file of my own: %q, %v", b, err)
			}
			if b, err := ReadFile(filepath.Join(folder, "theirs")); err == nil || !strings.Contains(err.Error(), "belongs to somebody else") {
				t.Errorf("a file of somebody else: %q, %v", b, err)
			}
		}
	}
	check()
	if err := os.RemoveAll(filepath.Dir(dir)); err != nil {
		t.Fatal(err)
	}
	check() // also when the service has no folder
}

// Another program that has the file open is no reason to set everything up again.
func TestFileInUse(t *testing.T) {
	p := place{dir: t.TempDir()}
	err := p.notOurs("config.json", windows.ERROR_SHARING_VIOLATION)
	if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || strings.Contains(err.Error(), "somebody else") || strings.Contains(err.Error(), "init") {
		t.Error(err)
	}
	for _, why := range []error{nil, windows.ERROR_ACCESS_DENIED, errLink} {
		if err := p.notOurs("config.json", why); !strings.Contains(err.Error(), "belongs to somebody else") {
			t.Errorf("%v: %v", why, err)
		}
	}
}

// Who starts a program normally has a config of their own, and learns where the old one is.
func TestOldConfig(t *testing.T) {
	own, old := t.TempDir(), t.TempDir()
	path, there := filepath.Join(own, "config.json"), filepath.Join(old, "config.json")
	if err := oldConfig(os.ErrNotExist, path, own, old); err != os.ErrNotExist { //nolint:errorlint // exactly this one
		t.Errorf("no old config: %v", err)
	}
	if err := os.WriteFile(there, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := oldConfig(os.ErrNotExist, path, own, old); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), `copy "`+there+`" "`+path+`"`) {
		t.Errorf("an old config: %v", err)
	}
	for _, other := range []string{filepath.Join(own, "typo", "config.json"), filepath.Join(own, "server.json"), there} {
		if err := oldConfig(os.ErrNotExist, other, own, old); err != os.ErrNotExist { //nolint:errorlint // exactly this one
			t.Errorf("%s was asked for by name: %v", other, err)
		}
	}
}

// asNormalUser runs f as the same person in a normal terminal: without the rights of an Administrator.
func asNormalUser(t *testing.T, f func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var mine, less windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &mine); err != nil {
		t.Fatal(err)
	}
	defer mine.Close()
	const withoutPrivileges = 1
	deny := windows.SIDAndAttributes{Sid: sid(t, "S-1-5-32-544")}
	system := windows.NewLazySystemDLL("advapi32.dll")
	if ok, _, err := system.NewProc("CreateRestrictedToken").Call(uintptr(mine), withoutPrivileges, 1, uintptr(unsafe.Pointer(&deny)), 0, 0, 0, 0, uintptr(unsafe.Pointer(&less))); ok == 0 {
		t.Fatal(err)
	}
	defer less.Close()
	if ok, _, err := system.NewProc("ImpersonateLoggedOnUser").Call(uintptr(less)); ok == 0 {
		t.Fatal(err)
	}
	defer func() {
		if err := windows.RevertToSelf(); err != nil {
			panic(err) // the other tests would run without rights
		}
	}()
	if admin, err := isAdmin(); err != nil || admin {
		t.Errorf("still an Administrator: %v", err)
	}
	f()
}

// The service has closed its folder, so a normal user can't even see whether a config is in it.
func TestOldConfigBehindAClosedFolder(t *testing.T) {
	needAdmin(t)
	own, old := t.TempDir(), t.TempDir()
	there := filepath.Join(old, "config.json")
	if err := os.WriteFile(there, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{there, old} {
		allow(t, path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)")
	}
	asNormalUser(t, func() {
		if _, err := os.Stat(there); !errors.Is(err, os.ErrPermission) {
			t.Errorf("the folder is not closed: %v", err)
		}
		if err := oldConfig(os.ErrNotExist, filepath.Join(own, "config.json"), own, old); !strings.Contains(err.Error(), "which only Administrators can open") || !strings.Contains(err.Error(), `copy "`+there) {
			t.Errorf("a closed folder: %v", err)
		}
	})
}
