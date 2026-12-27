package bundle

import (
	"os"

	"golang.org/x/sys/unix"
)

func exclusive(parent *os.File, old, to string) error {
	fd := int(parent.Fd())
	return unix.Renameat2(fd, old, fd, to, unix.RENAME_NOREPLACE)
}
