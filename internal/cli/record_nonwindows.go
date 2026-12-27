//go:build !windows

package cli

import "os"

func publishRecord(from, to string) error { return os.Rename(from, to) }
