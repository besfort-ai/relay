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
// They get their rights from a folder with those of ProgramData: others may read, and add files.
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
	allow(t, base, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;0x116;;;BU)(A;OICIIO;GA;;;CO)")
	for _, path := range []string{filepath.Dir(dir), dir, file} {
		giveTo(t, path, sid(t, "S-1-5-32-544"))
		allow(t, path, "D:")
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
		{"a file without a list of rights", func(t *testing.T, _, file string) { allow(t, file, "") }, true, true},
		// Every right but one of those that reading asks for. Deleting asks for it, too.
		{"a folder that Administrators can't open", func(t *testing.T, dir, _ string) {
			allow(t, dir, "D:P(A;;0x1f01f7;;;BA)")
			t.Cleanup(func() { allow(t, dir, "D:P(A;;FA;;;BA)") })
			if h, err := openForCheck(dir, windows.GENERIC_READ); !errors.Is(err, os.ErrPermission) {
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
		{"a link to the folder above", func(t *testing.T, dir, _ string) {
			above, other := filepath.Dir(dir), filepath.Join(t.TempDir(), "other")
			if err := os.Rename(above, other); err != nil {
				t.Fatal(err)
			}
			junction(t, above, other)
			giveTo(t, above, sid(t, "S-1-5-32-544"))
		}, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, dir, file := fakeProgramData(t)
			c.change(t, dir, file)
			b, err := ReadFile(file)
			if refused := err != nil && strings.Contains(err.Error(), "belongs to somebody else") && strings.Contains(err.Error(), "besfort init"); refused != c.refused || err == nil && string(b) != "{}" {
				t.Errorf("read %q, %v", b, err)
			}
			if _, again := ReadFile(file); (again != nil) != c.refused {
				t.Errorf("read once more: %v", again)
			}
			if err != nil && !strings.Contains(err.Error(), "make a new token on each device") {
				t.Errorf("others may have the old tokens: %v", err)
			}
			// For a file, whoever asks can say something else than to set everything up again.
			if foreign := strings.HasPrefix(c.name, "a file") && c.refused && !c.make; errors.Is(err, ErrForeign) != foreign {
				t.Errorf("ErrForeign should be %v: %v", foreign, err)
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

// Closing the folder takes away the rights that the files have from it. So whatever closes it has to
// refuse first, every time, and also when somebody keeps the config open or when another file is read.
func TestOthersCouldChangeTheFiles(t *testing.T) {
	needAdmin(t)
	const change = "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)"
	for way, prepare := range map[string]func(t *testing.T, dir, file string){
		"through the folder":       func(t *testing.T, dir, _ string) { allow(t, dir, change) },
		"through the folder above": func(t *testing.T, dir, _ string) { allow(t, filepath.Dir(dir), change) },
		"moved from another folder": func(t *testing.T, _, file string) {
			from := filepath.Join(t.TempDir(), "from")
			if err := os.Mkdir(from, 0o700); err != nil {
				t.Fatal(err)
			}
			allow(t, from, "D:P"+strings.TrimPrefix(change, "D:"))
			moved := filepath.Join(from, "config.json")
			if err := os.WriteFile(moved, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			giveTo(t, moved, sid(t, "S-1-5-32-544"))
			if err := errors.Join(os.Remove(file), os.Rename(moved, file)); err != nil {
				t.Fatal(err)
			}
			if got := rightsOf(t, file); !strings.Contains(got, "ID;0x1301bf;;;BU)") {
				t.Fatalf("the file has other rights now: %s", got)
			}
		},
	} {
		t.Run(way, func(t *testing.T) {
			_, dir, file := fakeProgramData(t)
			prepare(t, dir, file)
			refused := func(what string, err error) {
				t.Helper()
				if err == nil || !strings.Contains(err.Error(), "rename the folder") {
					t.Errorf("%s: %v", what, err)
				}
			}
			path, err := windows.UTF16PtrFromString(file)
			if err != nil {
				t.Fatal(err)
			}
			h, err := windows.CreateFile(path, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ReadFile(file)
			refused("somebody keeps it open", err)
			if err := windows.CloseHandle(h); err != nil {
				t.Fatal(err)
			}
			_, err = ReadFile(filepath.Join(dir, "server.json"))
			refused("a file that isn't there", err)
			log, err := OpenFile(filepath.Join(dir, "audit.jsonl"), os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
			if err == nil {
				_ = log.Close()
			}
			refused("the audit file", err)
			refused("a secret", dpapiStore{}.Set(t.Context(), "fw1", "made-up"))
			refused("the folder", MakeFolder(dir))
			_, err = ReadFile(file)
			refused("the config", err)
			users, _ := account("S-1-5-32-545")
			if said := strings.Contains(err.Error(), "A file that was moved"); said != strings.HasPrefix(way, "moved") || !strings.Contains(err.Error(), users+`" can change it`) || strings.Contains(err.Error(), "icacls") {
				t.Errorf("the advice for %s: %v", users, err)
			}
			if !strings.HasPrefix(way, "moved") {
				return
			}
			// What the message says helps.
			if err := errors.Join(os.WriteFile(file+".new", []byte("{}"), 0o600), os.Remove(file), os.Rename(file+".new", file)); err != nil {
				t.Fatal(err)
			}
			giveTo(t, file, sid(t, "S-1-5-32-544"))
			if _, err := ReadFile(file); err != nil {
				t.Errorf("the copy: %v", err)
			}
		})
	}
}

// Explorer gives an Administrator who clicks "Continue" a right of their own on the folder. The message
// names the command that takes it away, and after that everything works again.
func TestOwnAccountCanChangeTheFolder(t *testing.T) {
	needAdmin(t)
	_, dir, file := fakeProgramData(t)
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	mine := me.User.Sid.String()
	name, person := account(mine)
	if !person || !strings.Contains(name, `\`) {
		t.Fatalf("the account that runs the test: %q, %v", name, person)
	}
	for _, folder := range []string{filepath.Dir(dir), dir} {
		allow(t, folder, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+mine+")")
	}
	for _, folder := range []string{filepath.Dir(dir), dir} {
		_, err := ReadFile(file)
		if err == nil || !strings.Contains(err.Error(), name+`" can change it`) || !strings.Contains(err.Error(), `icacls "`+folder+`" /remove:g *`+mine+")") || !strings.Contains(err.Error(), "In every other case: In a terminal") {
			t.Fatalf("%s: %v", folder, err)
		}
		if out, err := exec.Command("icacls", folder, "/remove:g", "*"+mine).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	if _, err := ReadFile(file); err != nil {
		t.Errorf("after the command: %v", err)
	}
}

func TestAccount(t *testing.T) {
	for _, who := range []string{"S-1-5-21-1-2-3-4", "somebody"} { // deleted, and none at all
		if name, person := account(who); name != who || person {
			t.Errorf("%s: %q, %v", who, name, person)
		}
	}
	if name, person := account("S-1-5-32-545"); !strings.Contains(name, `\`) || person {
		t.Errorf("the group of all users: %q, %v", name, person)
	}
}

// Anybody may put a file into a folder that is still open. That must not stop the service.
func TestFileOfSomebodyElseInTheFolder(t *testing.T) {
	needAdmin(t)
	_, dir, file := fakeProgramData(t)
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	giveTo(t, other, sid(t, "S-1-5-32-545"))
	allow(t, other, "D:")
	if got := rightsOf(t, other); !strings.Contains(got, "ID;FA;;;BU)") {
		t.Fatalf("whoever makes a file there may change it: %s", got)
	}
	if _, err := ReadFile(file); err != nil {
		t.Error(err)
	}
	if _, err := ReadFile(other); !errors.Is(err, ErrForeign) {
		t.Errorf("the file of somebody else: %v", err)
	}
}

func TestMakeFolderCloses(t *testing.T) {
	needAdmin(t)
	_, dir, _ := fakeProgramData(t)
	open(t, dir)
	open(t, filepath.Dir(dir))
	if err := MakeFolder(dir); err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{dir, filepath.Dir(dir)} {
		if got := rightsOf(t, folder); strings.Contains(got, ";BU)") || !strings.Contains(got, "D:P") {
			t.Errorf("%s is still open: %s", folder, got)
		}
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

// In another folder it counts who made the file and who can change it, however the path leads there.
func TestAnotherFolder(t *testing.T) {
	needAdmin(t)
	_, dir, _ := fakeProgramData(t)
	base := t.TempDir()
	other, link := filepath.Join(base, "other"), filepath.Join(base, "link")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	junction(t, link, other)
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	refused := map[string]bool{"mine": false, "theirs": true, "readable": false, "open": true, "without rights": true}
	for name := range refused {
		if err := os.WriteFile(filepath.Join(other, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const closed = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	allow(t, filepath.Join(other, "mine"), closed+"(A;;FA;;;"+me.User.Sid.String()+")")
	giveTo(t, filepath.Join(other, "mine"), me.User.Sid)
	allow(t, filepath.Join(other, "theirs"), closed)
	giveTo(t, filepath.Join(other, "theirs"), sid(t, "S-1-5-32-545"))
	allow(t, filepath.Join(other, "readable"), closed+"(A;;FR;;;BU)")
	allow(t, filepath.Join(other, "open"), closed+"(A;;FW;;;AU)") // as in a new folder below C:\
	allow(t, filepath.Join(other, "without rights"), "")
	check := func() {
		t.Helper()
		for _, folder := range []string{other, link} {
			for name, no := range refused {
				b, err := ReadFile(filepath.Join(folder, name))
				if no && (!errors.Is(err, ErrForeign) || !strings.Contains(err.Error(), "or they can change it")) || !no && (err != nil || string(b) != "{}") {
					t.Errorf("%s: %q, %v", name, b, err)
				}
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
