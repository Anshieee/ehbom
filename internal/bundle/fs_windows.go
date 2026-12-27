package bundle

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Use the extended-length spelling for Win32 APIs after validating the
// ordinary absolute drive path. Device, stream and network names are rejected.
func nativePath(path string) (*uint16, error) {
	if len(path) < 3 || !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 || path[1] != ':' {
		return nil, ErrIO
	}
	if strings.HasSuffix(path, " ") || strings.HasSuffix(path, ".") || len(path) > 3 && !filepath.IsLocal(path[3:]) {
		return nil, ErrIO
	}
	return windows.UTF16PtrFromString(`\\?\` + path)
}

// PinPath opens each existing component without following reparse points.
// Denying delete sharing keeps the checked ancestors in place until release,
// including during the path-based MoveFileEx call.
func PinPath(path string) (func(), error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, ErrIO
	}
	if _, err = nativePath(abs); err != nil {
		return nil, err
	}
	var handles []windows.Handle
	release := func() {
		for i := len(handles) - 1; i >= 0; i-- {
			windows.CloseHandle(handles[i])
		}
	}
	dir := abs[:3]
	for part := range strings.SplitSeq(abs[3:], `\`) {
		if part == "" {
			continue
		}
		dir = filepath.Join(dir, part)
		p, err := nativePath(dir)
		if err != nil {
			release()
			return nil, err
		}
		h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			release()
			return nil, err
		}
		handles = append(handles, h)
		var info windows.ByHandleFileInformation
		if windows.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			release()
			return nil, ErrIO
		}
	}
	return release, nil
}

// Specify the owner explicitly even under elevated tokens where Windows
// may otherwise choose the Administrators group as the default owner.
func privateAttributes(inheritance string) (*windows.SecurityAttributes, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;" + inheritance + ";FA;;;" + sid + ")")
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	return &sa, nil
}

func newFile(root *os.Root, name string) (*os.File, error) {
	// Pin the stage while using CreateFile to apply the descriptor atomically.
	release, err := PinPath(root.Name())
	if err != nil {
		return nil, err
	}
	defer release()
	path := filepath.Join(root.Name(), name)
	p, err := nativePath(path)
	if err != nil {
		return nil, err
	}
	sa, err := privateAttributes("")
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// MkdirPrivate sets a protected, inheritable user-only ACL at creation.
// Windows ignores the group/other mode bits supplied to os.Mkdir.
func MkdirPrivate(path string) error {
	release, err := PinPath(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer release()
	p, err := nativePath(path)
	if err != nil {
		return err
	}
	sa, err := privateAttributes("OICI")
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(p, sa); err != nil {
		return err
	}
	if !Private(path) {
		return ErrIO
	}
	return nil
}

// Private verifies the effective ACL, including inherited entries. Reject
// filesystems without ACL support and any broader or ambiguous grant.
func Private(path string) bool {
	release, err := PinPath(path)
	if err != nil {
		return false
	}
	defer release()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	sd, err := windows.GetNamedSecurityInfo(`\\?\`+path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !user.User.Sid.Equals(owner) {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return false
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	return windows.GetAce(acl, 0, &ace) == nil && ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE &&
		ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 &&
		user.User.Sid.Equals((*windows.SID)(unsafe.Pointer(&ace.SidStart)))
}

func makeStage(root *os.Root, name string) error {
	return MkdirPrivate(filepath.Join(root.Name(), name))
}

// Files are flushed before publication. Windows directory handles cannot
// be fsynced, so the final same-volume rename requests write-through.
func syncDir(*os.File) error { return nil }

func exclusive(parent *os.File, old, to string) error {
	return MoveExclusive(filepath.Join(parent.Name(), old), filepath.Join(parent.Name(), to))
}

// MoveExclusive commits within a pinned parent. Never allow replacement or
// copy-and-delete fallback across volumes.
func MoveExclusive(from, to string) error {
	a, err := nativePath(from)
	if err != nil {
		return err
	}
	b, err := nativePath(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(a, b, windows.MOVEFILE_WRITE_THROUGH)
}
