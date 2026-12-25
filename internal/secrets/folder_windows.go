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
// Administrators and SYSTEM owns or can change. In every other folder the same goes for an
// Administrator, but there the file can also be their own.
func ReadFile(path string) ([]byte, error) {
	service, err := forService(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if service != nil {
		return service.read(filepath.Join(service.dir, filepath.Base(path)))
	}
	b, err := readOwn(path, true)
	if errors.Is(err, os.ErrNotExist) {
		own, e1 := ownPlace()
		old, e2 := servicePlace()
		if e1 == nil && e2 == nil {
			err = oldConfig(err, path, filepath.Dir(own.dir), filepath.Dir(old.dir))
		}
	}
	return b, err
}

// ReadTrusted reads a file that decides which devices the relay trusts. An Administrator gets only one
// that nobody but Administrators and SYSTEM owns or can change, also in another folder. The service can
// read no other, and so a check in a terminal says the same as the service.
func ReadTrusted(path string) ([]byte, error) {
	service, err := forService(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if service != nil {
		return service.read(filepath.Join(service.dir, filepath.Base(path)))
	}
	return readOwn(path, false)
}

// readOwn looks at the open file and not at its path. A link, a share or a second drive letter can
// lead somewhere else in the next moment, but nobody without the rights of an Administrator can make a
// file on this computer look like an Administrator's. For a file on a share its server says who owns it,
// and a removable drive can come from another computer. With mine it also takes a file of the person who
// runs the program.
func readOwn(path string, mine bool) ([]byte, error) {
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
		if mine {
			service.may = append(service.may, me.User.Sid.String())
		}
		ours, others, err := service.othersCanChange(windows.Handle(f.Fd()), anyRight)
		if err != nil {
			return nil, fmt.Errorf("the relay can't see who made %s, so it does not use it: %w", path, err)
		}
		if !ours || others != "" {
			return nil, foreignFile{fmt.Errorf("%s belongs to somebody else, or they can change it, so the relay does not use it with the rights of an Administrator. "+
				"Read it. If it is right and the relay runs as a service, copy it into %s. If only you start the relay, a folder in your own profile is right, too. In a folder right below C:\\, others can change new files", path, filepath.Dir(service.dir))}
		}
	}
	return io.ReadAll(f)
}

// OpenFile opens a file that the relay writes to. In the folder of the service it refuses a link, and
// a file that somebody else owns or can change.
func OpenFile(path string, flag int, perm os.FileMode) (*os.File, error) {
	service, err := forService(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if service == nil {
		return os.OpenFile(path, flag, perm)
	}
	path = filepath.Join(service.dir, filepath.Base(path))
	// Once the folder is closed, nobody else can put another file there.
	if err := service.closeOwn(); err != nil {
		return nil, err
	}
	// This opens a link itself and not what is behind it. All looks are at the open file, because one
	// that somebody else left there can still change until then.
	f, err := os.OpenFile(path, flag|windows.FILE_FLAG_OPEN_REPARSE_POINT, perm)
	if errors.Is(err, os.ErrPermission) {
		return nil, fmt.Errorf("%w (%w)", ErrForeign, err)
	}
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && info.Mode().IsRegular() {
		var owner bool
		var others string
		if owner, others, err = service.othersCanChange(windows.Handle(f.Fd()), anyRight); err == nil && owner && others == "" {
			return f, nil
		}
	}
	return nil, errors.Join(ErrForeign, err, f.Close())
}

// foreignFile is an error that is ErrForeign, with a text of its own.
type foreignFile struct{ error }

func (foreignFile) Is(target error) bool { return target == ErrForeign }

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
	if strings.EqualFold(asked, p.dir) || sameFile(asked, p.dir) {
		return &p, nil
	}
	return nil, nil
}

func sameFile(a, b string) bool {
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
	return p.refuse(path, reason, "That can also be you, if you set the relay up in a normal terminal. ")
}

// changeable refuses a file or folder that who can change.
func (p place) changeable(path, who string) error {
	name, person := account(who)
	advice := ""
	if person { // a group is never there because of one click
		advice = fmt.Sprintf("If that is your own account, for example because you opened the folder in Explorer and clicked \"Continue\", read the files. If they are right, "+
			"take the right away in a terminal opened with \"Run as administrator\" (icacls \"%s\" /remove:g *%s) and try again. In every other case: ", path, who)
	}
	return p.refuse(path, `: "`+name+`" can change it`, advice)
}

// moved refuses a file that who can change by a right from a folder.
func (p place) moved(path, who string) error {
	name, _ := account(who)
	return p.refuse(path, `: "`+name+`" can change it`, "A file that was moved keeps the rights from its old folder. If you moved it there yourself, read it. If it is right, "+
		"copy it under a new name in a terminal opened with \"Run as administrator\", delete the moved one and give the copy its name. In every other case: ")
}

// account is the name that Windows shows for an account, and whether it is that of a single person.
func account(who string) (name string, person bool) {
	id, err := windows.StringToSid(who)
	if err != nil {
		return who, false
	}
	name, domain, kind, err := id.LookupAccount("")
	if err != nil { // deleted, or its domain doesn't answer
		return who, false
	}
	if domain != "" {
		name = domain + `\` + name
	}
	return name, kind == windows.SidTypeUser
}

// refuse says how to start again from nothing. advice stands before it.
func (p place) refuse(path, reason, advice string) error {
	return fmt.Errorf("%s belongs to somebody else on this computer, or they can change it, so the relay does not use it%s. %sIn a terminal opened with \"Run as administrator\", rename the folder %s, "+
		"run \"besfort init\", make a new token on each device and store that one, because other people could read the old ones. Then delete the old ones: they are in a folder \"secrets\", in the renamed folder or in \"relay\" there. If the relay was connected to a server, remove it there and connect it again. "+
		"Read the old files before you copy anything from them", path, reason, advice, filepath.Dir(p.dir))
}

// closeOwn closes the folder and the one above it. It refuses one that somebody else made, or that is
// in a folder of somebody else: they may still have it open, or put another one in its place. It also
// refuses when others could change the files in it, see passedOn.
func (p place) closeOwn() error {
	folders := []string{filepath.Dir(p.dir), p.dir}
	for _, dir := range folders {
		h, err := openForCheck(dir, windows.GENERIC_READ)
		if errors.Is(err, os.ErrNotExist) {
			return &os.PathError{Op: "open", Path: dir, Err: err}
		}
		if err != nil {
			return p.notOurs(dir, err)
		}
		owner, _, e1 := p.othersCanChange(h, anyRight)
		_, others, e2 := p.othersCanChange(h, passedOn)
		if err = errors.Join(e1, e2, windows.CloseHandle(h)); err != nil || !owner {
			return p.notOurs(dir, err)
		}
		if others != "" {
			return p.changeable(dir, others)
		}
	}
	if err := p.lookAtFiles(); err != nil {
		return err
	}
	for _, dir := range folders {
		one := p
		one.dir = dir
		if err := one.lock(); err != nil {
			return p.notOurs(dir, err)
		}
	}
	return nil
}

// lookAtFiles refuses the folder when others can change a file in it by a right that closing the folder
// would take away. A file that was moved here still has such rights from its old folder. Files of
// somebody else don't count here: they stay theirs, and anybody could have put one into an open folder.
func (p place) lookAtFiles() error {
	files, err := os.ReadDir(p.dir)
	if err != nil {
		return p.notOurs(p.dir, err)
	}
	for _, file := range files {
		if file.IsDir() {
			continue
		}
		path := filepath.Join(p.dir, file.Name())
		// Nobody can block this look by keeping the file open. That only works against reading.
		h, err := openForCheck(path, windows.READ_CONTROL)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			continue // gone, or closed to us as well: whoever reads it later gets the error
		}
		if err != nil {
			return p.notOurs(path, err)
		}
		owner, others, err := p.othersCanChange(h, fromFolder)
		if err = errors.Join(err, windows.CloseHandle(h)); err != nil {
			return p.notOurs(path, err)
		}
		if owner && others != "" {
			return p.moved(path, others)
		}
	}
	return nil
}

// read closes the folder first, because older versions left it open.
func (p place) read(path string) ([]byte, error) {
	if err := p.closeOwn(); err != nil {
		return nil, err
	}
	h, err := openForCheck(path, windows.GENERIC_READ)
	if errors.Is(err, os.ErrNotExist) {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err != nil {
		return nil, p.notOurs(path, err)
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, foreignFile{fmt.Errorf("%s is not a file", path)}
	}
	if owner, others, err := p.othersCanChange(h, anyRight); err != nil || !owner {
		return nil, foreignFile{p.notOurs(path, err)}
	} else if others != "" {
		return nil, foreignFile{p.changeable(path, others)}
	}
	return io.ReadAll(f)
}

// openForCheck opens a file or folder itself, also when it is a link.
func openForCheck(path string, access uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

// readOnly are the rights that change nothing.
const readOnly = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE | windows.GENERIC_READ | windows.GENERIC_EXECUTE

// Which rights othersCanChange looks at. Closing a folder takes away the rights that the files in it have
// from the folder. After that, what others changed would look like ours. So the relay looks before.
const (
	anyRight   = 0
	passedOn   = windows.OBJECT_INHERIT_ACE // the files in the folder get it
	fromFolder = windows.INHERITED_ACE      // the file has it from its folder
)

// creatorOwner stands for whoever makes a file. Every new folder of ProgramData passes on a right for it.
const creatorOwner = "S-1-3-0"

// everyone is the group of all accounts.
const everyone = "S-1-1-0"

// othersCanChange looks at who owns a file or folder, and who else may do more than read. others is the
// first one that it finds, and empty when there is none.
func (p place) othersCanChange(h windows.Handle, which uint8) (ownerIsOurs bool, others string, err error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, everyone, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false, everyone, err
	}
	list, _, err := sd.DACL()
	if err != nil {
		return false, everyone, err
	}
	ownerIsOurs = owner != nil && slices.Contains(p.may, owner.String())
	if list == nil {
		// Everybody may do everything. A folder doesn't pass that on. But a file can get a list when its
		// folder is closed, and then nobody sees it any more.
		if which == passedOn {
			return ownerIsOurs, "", nil
		}
		return ownerIsOurs, everyone, nil
	}
	for i := range uint32(list.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(list, i, &ace); err != nil {
			return false, everyone, err
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE || which != anyRight && ace.Header.AceFlags&which == 0 {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return ownerIsOurs, "somebody", nil // a kind of right that files usually don't have
		}
		who := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if ace.Mask&^readOnly != 0 && !slices.Contains(p.may, who) && (which != passedOn || who != creatorOwner) {
			return ownerIsOurs, who, nil
		}
	}
	return ownerIsOurs, "", nil
}
