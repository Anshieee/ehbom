//go:build !windows

package bundle

import "os"

// POSIX publication uses the pinned directory descriptor.
func PinPath(string) (func(), error)             { return func() {}, nil }
func MkdirPrivate(path string) error             { return os.Mkdir(path, 0700) }
func makeStage(root *os.Root, name string) error { return root.Mkdir(name, 0700) }
func syncDir(dir *os.File) error                 { return dir.Sync() }

func newFile(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
}
