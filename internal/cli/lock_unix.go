//go:build darwin || linux

package cli

import (
	"os"
	"syscall"

	"github.com/embedharbor/ehbom/internal/bundle"
	"golang.org/x/sys/unix"
)

func privateDir(_ string, fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && fi.IsDir() && fi.Mode().Perm()&0077 == 0 && int(st.Uid) == os.Geteuid()
}

func lockHistory(path string) (*os.File, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, bundle.ErrIO
	}
	f := os.NewFile(uintptr(fd), path)
	st, e := f.Stat()
	if e != nil || !privateDir(path, st) || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		f.Close()
		return nil, workflowError{"HISTORY_BUSY", "Cannot lock private history. Wait for the other operation and retry."}
	}
	return f, nil
}
