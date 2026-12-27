//go:build !windows

package bundle

import "os"

// POSIX publication uses the pinned directory descriptor.
func PinPath(string) (func(), error)             { return func() {}, nil }
func MkdirPrivate(path string) error             { return os.Mkdir(path, 0700) }
func makeStage(root *os.Root, name string) error { return root.Mkdir(name, 0700) }
func syncDir(dir *os.File) error                 { return dir.Sync() }
