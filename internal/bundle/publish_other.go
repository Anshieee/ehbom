//go:build !linux && !darwin && !windows

package bundle

import "os"

func exclusive(parent *os.File, old, to string) error { return ErrIO }
