//go:build darwin || linux || windows

package bundle

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
)

func TestExclusive(t *testing.T) {
	d := t.TempDir()
	name := filepath.Join(d, "result")
	var ok atomic.Int32
	var group sync.WaitGroup
	for i := 0; i < 10; i++ {
		group.Go(func() {
			if Save(name, []byte("one")) == nil {
				ok.Add(1)
			}
		})
	}
	group.Wait()
	if ok.Load() != 1 {
		t.Fatal("publish collision")
	}
	raw, e := File(name, 3)
	if e != nil || !bytes.Equal(raw, []byte("one")) {
		t.Fatal("readback")
	}
	if _, e = File(name, 2); e != ErrSize {
		t.Fatal("size")
	}
	st, e := os.Stat(name)
	if e != nil || runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
		t.Fatal("public file")
	}
	if SaveBundle(filepath.Join(d, "invalid"), map[string][]byte{"../outside": []byte("oops")}) == nil {
		t.Fatal("escaped")
	}
	items, _ := os.ReadDir(d)
	if len(items) != 1 {
		t.Fatal("left partial output")
	}
	link := filepath.Join(d, "link")
	t.Run("symlink", func(t *testing.T) {
		if err := os.Symlink(name, link); err != nil {
			if runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(1314)) {
				t.Skip("symlink privilege unavailable")
			}
			t.Fatal(err)
		}
		if _, e := File(link, 3); e == nil || Save(link, []byte("two")) == nil {
			t.Fatal("symlink")
		}
	})
	if _, e = Load(d); e == nil {
		t.Fatal("unknown bundle members")
	}
	if _, e = Read(bytes.NewReader([]byte("abc")), 2); e != ErrSize {
		t.Fatal("max+1")
	}
}
