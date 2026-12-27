package bundle

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestWindowsJunctionAndStream(t *testing.T) {
	d := t.TempDir()
	real, link := filepath.Join(d, "real"), filepath.Join(d, "junction")
	if err := os.Mkdir(real, 0700); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, real).CombinedOutput(); err != nil {
		t.Fatalf("junction: %v %s", err, output)
	}
	src := filepath.Join(real, "input")
	if err := Save(src, []byte("ok")); err != nil {
		t.Fatal(err)
	}
	if !Private(src) {
		t.Fatal("expected private ACL")
	}
	if _, err := File(filepath.Join(link, "input"), 2); err == nil {
		t.Fatal("read through junction")
	}
	for _, p := range []string{filepath.Join(link, "output"), src + ":stream"} {
		if Save(p, []byte("fail")) == nil {
			t.Fatal("unsafe output accepted")
		}
	}
	if _, err := os.Stat(filepath.Join(real, "output")); !os.IsNotExist(err) {
		t.Fatal("published through junction")
	}
}

func TestMoveExclusive(t *testing.T) {
	d := t.TempDir()
	a, b := filepath.Join(d, "new"), filepath.Join(d, "existing")
	if Save(a, []byte("new")) != nil || Save(b, []byte("existing")) != nil {
		t.Fatal("setup")
	}
	if MoveExclusive(a, b) == nil {
		t.Fatal("overwrote target")
	}
	if data, err := os.ReadFile(b); err != nil || string(data) != "existing" {
		t.Fatal("target changed")
	}
}
