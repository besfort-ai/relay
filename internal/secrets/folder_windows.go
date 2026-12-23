// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrets

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Folder is where the config of the person who runs the program is, next to their secrets.
func Folder() (string, error) {
	p, err := current()
	return filepath.Dir(p.dir), err
}

// MakeFolder makes the folder for a config. The one of the service is closed for everybody but
// Administrators and SYSTEM, like the one for its secrets.
func MakeFolder(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	service, err := forService(dir)
	if err != nil || service == nil {
		return err
	}
	return service.closeOwn()
}

// ReadFile reads a config. From the folder of the service it takes only a file that nobody but
// Administrators and SYSTEM owns or can change. In every other folder an Administrator gets no file
// that somebody else made.
func ReadFile(path string) ([]byte, error) {
	service, err := forService(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if service != nil {
		return service.read(filepath.Join(service.dir, filepath.Base(path)))
	}
	b, err := readOwn(path)
	if errors.Is(err, os.ErrNotExist) {
		own, e1 := ownPlace()
		old, e2 := servicePlace()
		if e1 == nil && e2 == nil {
			err = oldConfig(err, path, filepath.Dir(own.dir), filepath.Dir(old.dir))
		}
	}
	return b, err
}

// readOwn looks at the open file and not at its path. A link, a share or a second drive letter can
// lead somewhere else in the next moment, but nobody can make a file look like an Administrator's.
func readOwn(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if admin, err := isAdmin(); err != nil {
		return nil, err
	} else if admin {
		service, e1 := servicePlace()
		me, e2 := windows.GetCurrentProcessToken().GetTokenUser()
		if err := errors.Join(e1, e2); err != nil {
			return nil, err
		}
		ours, _, err := place{may: append(service.may, me.User.Sid.String())}.othersCanChange(windows.Handle(f.Fd()))
		if err != nil {
			return nil, fmt.Errorf("the relay can't see who made %s, so it does not use it: %w", path, err)
		}
		if !ours {
			return nil, fmt.Errorf("%s belongs to somebody else, so the relay does not use it with the rights of an Administrator. Read it, and copy it into a folder of your own on this computer if it is right", path)
		}
	}
	return io.ReadAll(f)
}

// oldConfig says what to do when the config of a person is still in the folder that older versions
// had for everybody. It is only about the config that is used when nobody names another one.
func oldConfig(err error, path, ownDir, oldDir string) error {
	own, old := filepath.Join(ownDir, "config.json"), filepath.Join(oldDir, "config.json")
	if asked, e := filepath.Abs(path); e != nil || !strings.EqualFold(asked, own) || strings.EqualFold(own, old) {
		return err
	}
	const now = "%w. Your own config is there now, and programs that you start normally no longer use the older one"
	switch there, e := exists(old); {
	case there:
		return fmt.Errorf(now+". If you made it, run \"besfort init\" and then: copy \"%s\" \"%s\"", err, old, own)
	case errors.Is(e, os.ErrPermission): // the service has closed the folder
		return fmt.Errorf(now+". There may be one in %s, which only Administrators can open. If you made it, run \"besfort init\", "+
			"and then in a terminal opened with \"Run as administrator\": copy \"%s\" \"%s\"", err, oldDir, old, own)
	}
	return err
}

// ServiceOnly says for whom a connection to a server is, when the person who asks can't see it.
func ServiceOnly() string {
	if admin, err := isAdmin(); err == nil && admin {
		return ""
	}
	return "On Windows only the relay's service connects to a server. To see whether it is connected, use a terminal opened with \"Run as administrator\""
}

// forService is the place of the service, if dir is its folder and an Administrator or the service
// asks.
func forService(dir string) (*place, error) {
	admin, err := isAdmin()
	if err != nil || !admin {
		return nil, err
	}
	p, err := servicePlace()
	if err != nil {
		return nil, err
	}
	p.dir = filepath.Dir(p.dir)
	asked, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	// The name goes first: what is in ProgramData can belong to somebody who changes it between two
	// looks. Other names are for the messages and for closing the folder. readOwn doesn't rely on them.
	if strings.EqualFold(asked, p.dir) || sameFolder(asked, p.dir) {
		return &p, nil
	}
	return nil, nil
}

func sameFolder(a, b string) bool {
	x, e1 := os.Stat(a)
	y, e2 := os.Stat(b)
	return e1 == nil && e2 == nil && os.SameFile(x, y)
}

// notOurs refuses a file or folder. why is what Windows says when the relay can't even look at it.
func (p place) notOurs(path string, why error) error {
	reason := ""
	if why != nil {
		if !errors.Is(why, os.ErrPermission) && !errors.Is(why, errLink) {
			return fmt.Errorf("the relay can't read %s now, perhaps because another program has it open. Try again: %w", path, why)
		}
		reason = " (" + why.Error() + ")"
	}
	return fmt.Errorf("%s belongs to somebody else on this computer, or they can change it, so the relay does not use it%s. "+
		"That can also be you, if you set the relay up in a normal terminal. In a terminal opened with \"Run as administrator\", rename the folder %s, "+
		"run \"besfort init\" and store the tokens again. If the relay was connected to a server, remove it there and connect it again. "+
		"Read the old files before you copy anything from them", path, reason, filepath.Dir(p.dir))
}

// closeOwn closes the folder. It refuses one that somebody else made, or that is in a folder of
// somebody else: they may still have it open, or put another one in its place.
func (p place) closeOwn() error {
	for _, dir := range []string{filepath.Dir(p.dir), p.dir} {
		h, err := openForCheck(dir)
		if errors.Is(err, os.ErrNotExist) {
			return &os.PathError{Op: "open", Path: dir, Err: err}
		}
		if err != nil {
			return p.notOurs(dir, err)
		}
		owner, _, err := p.othersCanChange(h)
		if err = errors.Join(err, windows.CloseHandle(h)); err != nil || !owner {
			return p.notOurs(dir, err)
		}
	}
	if err := p.lock(); err != nil {
		return p.notOurs(p.dir, err)
	}
	return nil
}

// read closes the folder first, because older versions left it open.
func (p place) read(path string) ([]byte, error) {
	if err := p.closeOwn(); err != nil {
		return nil, err
	}
	h, err := openForCheck(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err != nil {
		return nil, p.notOurs(path, err)
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.Join(err, fmt.Errorf("%s is not a file", path))
	}
	if owner, others, err := p.othersCanChange(h); err != nil || !owner || others {
		return nil, p.notOurs(path, err)
	}
	return io.ReadAll(f)
}

// openForCheck opens a file or folder itself, also when it is a link.
func openForCheck(path string) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

// readOnly are the rights that change nothing.
const readOnly = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE | windows.GENERIC_READ | windows.GENERIC_EXECUTE

// othersCanChange looks at who owns a file or folder, and whether anybody else may do more than read.
func (p place) othersCanChange(h windows.Handle) (ownerIsOurs, others bool, err error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, true, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false, true, err
	}
	list, _, err := sd.DACL()
	if err != nil {
		return false, true, err
	}
	ownerIsOurs = owner != nil && slices.Contains(p.may, owner.String())
	if list == nil { // everybody may do everything
		return ownerIsOurs, true, nil
	}
	for i := range uint32(list.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(list, i, &ace); err != nil {
			return false, true, err
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			ace.Mask&^readOnly != 0 && !slices.Contains(p.may, (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()) {
			return ownerIsOurs, true, nil
		}
	}
	return ownerIsOurs, false, nil
}
