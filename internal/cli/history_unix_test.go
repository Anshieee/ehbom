//go:build darwin || linux

package cli

import (
	"os"
	"testing"
)

func exposeDirectory(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
}
