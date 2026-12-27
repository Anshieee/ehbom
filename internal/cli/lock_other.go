//go:build !darwin && !linux

package cli

import "os"

func privateDir(os.FileInfo) bool          { return false }
func lockHistory(string) (*os.File, error) { return nil, invalidHistory }
