//go:build !darwin && !linux && !windows

package cli

import "os"

func privateDir(string, os.FileInfo) bool  { return false }
func lockHistory(string) (*os.File, error) { return nil, invalidHistory }
