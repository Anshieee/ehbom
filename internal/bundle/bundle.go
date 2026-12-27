// Package bundle publishes only fresh files and directories. The source is
// never opened for writing. All members are written before the commit point.
package bundle

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	c "github.com/embedharbor/ehbom/pkg/contract"
)

var ErrIO = errors.New("FILE_IO")
var ErrSize = errors.New("SIZE_LIMIT")
var ErrCommitted = errors.New("PUBLISHED_CHECK_DURABILITY")

func Read(r io.Reader, limit int) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if e != nil {
		return nil, ErrIO
	}
	if len(b) > limit {
		return nil, ErrSize
	}
	return b, nil
}
func File(path string, limit int) ([]byte, error) {
	release, e := PinPath(path)
	if e != nil {
		return nil, ErrIO
	}
	defer release()
	item, e := os.Lstat(path)
	if e != nil || !item.Mode().IsRegular() {
		return nil, ErrIO
	}
	if item.Size() > int64(limit) {
		return nil, ErrSize
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, ErrIO
	}
	defer f.Close()
	stat, e := f.Stat()
	if e != nil || !os.SameFile(item, stat) {
		return nil, ErrIO
	}
	b, e := Read(f, limit)
	if e != nil {
		return nil, e
	}
	if len(b) != int(stat.Size()) {
		return nil, ErrIO
	}
	return b, nil
}
func Load(dir string) (map[string][]byte, error) {
	release, e := PinPath(dir)
	if e != nil {
		return nil, ErrIO
	}
	defer release()
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() {
		return nil, ErrIO
	}
	names := []string{"revised.json", "plan.json", "before.json", "after.json", "run.lock.json", "after.lock.json", "receipt.json"}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != len(names) {
		return nil, ErrIO
	}
	m := map[string][]byte{}
	for _, n := range names {
		limit := c.MaxRecord
		if n == "revised.json" {
			limit = c.MaxSource
		}
		if strings.Contains(n, "lock") || n == "receipt.json" {
			limit = 65536
		}
		b, e := File(filepath.Join(dir, n), limit)
		if e != nil {
			return nil, e
		}
		m[n] = b
	}
	return m, nil
}
func write(dir *os.Root, name string, b []byte) error {
	f, e := newFile(dir, name)
	if e != nil {
		return ErrIO
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); ce != nil || e != nil {
		return ErrIO
	}
	check, e := dir.Open(name)
	if e != nil {
		return ErrIO
	}
	defer check.Close()
	v, e := Read(check, len(b))
	if e != nil || !bytes.Equal(v, b) {
		return ErrIO
	}
	return nil
}

// Close all staging handles before the rename, as Windows denies moves of open directories.
func writeStage(root *os.Root, stage string, files map[string][]byte) error {
	tmp, e := root.OpenRoot(stage)
	if e != nil {
		return ErrIO
	}
	defer tmp.Close()
	for name, data := range files {
		if !filepath.IsLocal(name) || filepath.Base(name) != name || name == "." {
			return ErrIO
		}
		if e = write(tmp, name, data); e != nil {
			return e
		}
	}
	f, e := tmp.Open(".")
	if e != nil {
		return ErrIO
	}
	e = syncDir(f)
	ce := f.Close()
	if e != nil || ce != nil {
		return ErrIO
	}

	return nil
}

func publish(target string, files map[string][]byte, single bool) error {
	if target == "" || target == "-" || len(files) == 0 {
		return ErrIO
	}
	abs, e := filepath.Abs(target)
	if e != nil {
		return ErrIO
	}
	parent, base := filepath.Dir(abs), filepath.Base(abs)
	if base == "." || base == string(os.PathSeparator) {
		return ErrIO
	}
	release, e := PinPath(parent)
	if e != nil {
		return ErrIO
	}
	defer release()
	// Resolve once, then publish relative to the pinned parent descriptor.
	resolved, e := filepath.EvalSymlinks(parent)
	if e != nil {
		return ErrIO
	}
	d, e := os.Open(resolved)
	if e != nil {
		return ErrIO
	}
	defer d.Close()
	a, e := d.Stat()
	if e != nil || !a.IsDir() {
		return ErrIO
	}
	root, e := os.OpenRoot(resolved)
	if e != nil {
		return ErrIO
	}
	defer root.Close()
	b, e := root.Stat(".")
	if e != nil || !os.SameFile(a, b) {
		return ErrIO
	}
	if _, e = root.Lstat(base); !errors.Is(e, os.ErrNotExist) {
		return ErrIO
	}
	var x [16]byte
	if _, e = rand.Read(x[:]); e != nil {
		return ErrIO
	}
	stage := ".ehbom-" + hex.EncodeToString(x[:])
	if e = makeStage(root, stage); e != nil {
		return ErrIO
	}
	pending := true
	defer func() {
		if pending || single {
			_ = root.RemoveAll(stage)
		}
	}()
	if e = writeStage(root, stage, files); e != nil {
		return e
	}
	from := stage
	if single {
		from = filepath.Join(stage, "output")
	}
	if e = exclusive(d, from, base); e != nil {
		return ErrIO
	}
	pending = false
	if e = syncDir(d); e != nil {
		return ErrCommitted
	}
	return nil
}
func Save(path string, b []byte) error                      { return publish(path, map[string][]byte{"output": b}, true) }
func SaveBundle(path string, files map[string][]byte) error { return publish(path, files, false) }
