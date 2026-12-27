package bundle

import "golang.org/x/sys/unix"

func exclusive(fd int, old, to string) error {
	return unix.Renameat2(fd, old, fd, to, unix.RENAME_NOREPLACE)
}
