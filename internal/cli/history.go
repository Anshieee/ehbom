package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/embedharbor/ehbom/internal/bundle"
	c "github.com/embedharbor/ehbom/pkg/contract"
	"github.com/embedharbor/ehbom/pkg/engine"
)

// A history is scoped to one user and one physical working directory. Never
// discover records by searching a checkout or following a path supplied by ID.
var (
	idPattern      = regexp.MustCompile("^[0-9]{8}-[a-f0-9]{16}$")
	invalidHistory = workflowError{"INVALID_HISTORY", "The local history has an invalid or unsafe record. Check the private history directory before continuing."}
	noFix          = workflowError{"NO_ACTIVE_FIX", "No active fix in this working directory. Run ehbom history where you ran fix."}
)

type historyMeta struct {
	Source     string `json:"source"`
	Revision   string `json:"revision"`
	Created    string `json:"created"`
	ReceiptSHA string `json:"receiptSha256"`
	BatchSize  int    `json:"batchSize,omitempty"`
}

type record struct {
	historyMeta
	ID, dir  string
	restored bool
}

func (r record) bundlePath() string { return filepath.Join(r.dir, "bundle") }
func (r record) undoPath() string   { return filepath.Join(r.dir, "restored") }

func historyRoot() (string, error) {
	dir, e := os.UserConfigDir()
	if e != nil || !filepath.IsAbs(dir) {
		return "", bundle.ErrIO
	}
	path, e := os.Getwd()
	if e != nil {
		return "", bundle.ErrIO
	}
	release, e := bundle.PinPath(path)
	if e != nil {
		return "", bundle.ErrIO
	}
	defer release()
	path, e = filepath.EvalSymlinks(path)
	if e != nil {
		return "", bundle.ErrIO
	}
	return filepath.Join(dir, "ehbom", "history", c.Digest([]byte(path))), nil
}

type journal struct {
	root    string
	lock    *os.File
	release func()
	runs    []record
}

func (j journal) close() {
	if j.lock != nil {
		_ = j.lock.Close()
	}
	if j.release != nil {
		j.release()
	}
}

// No history is created by listing, cancellation, unavailable repairs or a
// failed confirmation. Serialize competing commits and undo across processes.
func openJournal(create bool) (*journal, error) {
	root, e := historyRoot()
	if e != nil {
		return nil, e
	}
	j := &journal{root: root}
	base := filepath.Dir(filepath.Dir(root))
	if runtime.GOOS != "windows" && create && os.MkdirAll(filepath.Dir(base), 0700) != nil {
		return nil, bundle.ErrIO
	}
	configRelease, e := bundle.PinPath(filepath.Dir(base))
	if !create && errors.Is(e, os.ErrNotExist) {
		return j, nil
	}
	if e != nil {
		return nil, bundle.ErrIO
	}
	defer configRelease()
	for _, path := range []string{base, filepath.Dir(root), root} {
		if create {
			if e = bundle.MkdirPrivate(path); e != nil && !errors.Is(e, os.ErrExist) {
				return nil, bundle.ErrIO
			}
		}
		fi, err := os.Lstat(path)
		if !create && errors.Is(err, os.ErrNotExist) {
			return j, nil
		}
		if err != nil || !privateDir(path, fi) {
			return nil, invalidHistory
		}
	}
	j.release, e = bundle.PinPath(root)
	if e != nil {
		return nil, invalidHistory
	}
	j.lock, e = lockHistory(root)
	if e != nil {
		j.close()
		return nil, e
	}
	if e = j.load(); e != nil {
		j.close()
		return nil, e
	}
	return j, nil
}

func (j *journal) load() error {
	entries, e := os.ReadDir(j.root)
	if e != nil {
		return bundle.ErrIO
	}
	for _, entry := range entries {
		id := entry.Name()
		// A killed process may leave an unpublished staging directory. It
		// must never become a selectable run or hide older complete runs.
		if strings.HasPrefix(id, ".pending-") && entry.IsDir() {
			continue
		}
		if !idPattern.MatchString(id) || !entry.IsDir() {
			return invalidHistory
		}
		r := record{ID: id, dir: filepath.Join(j.root, id)}
		st, e := entry.Info()
		if e != nil || !privateDir(r.dir, st) {
			return invalidHistory
		}
		b, e := bundle.File(filepath.Join(r.dir, "record.json"), 65536)
		if e != nil || c.Digest(b)[:16] != id[9:] || c.Decode(b, &r.historyMeta) != nil ||
			!filepath.IsAbs(r.Source) || !filepath.IsAbs(r.Revision) || r.Source == r.Revision || len(r.ReceiptSHA) != 64 {
			return invalidHistory
		}
		if _, e = time.Parse(time.RFC3339Nano, r.Created); e != nil || r.BatchSize < 0 || r.BatchSize == 1 || r.BatchSize > c.MaxBatch {
			return invalidHistory
		}
		if st, e = os.Lstat(r.bundlePath()); e != nil || !privateDir(r.bundlePath(), st) {
			return invalidHistory
		}
		receipt, e := bundle.File(filepath.Join(r.bundlePath(), "receipt.json"), 65536)
		if e != nil || c.Digest(receipt) != r.ReceiptSHA {
			return invalidHistory
		}
		st, e = os.Lstat(r.undoPath())
		if e == nil {
			if !privateDir(r.undoPath(), st) {
				return invalidHistory
			}
			var rec c.Receipt
			b, e = bundle.File(filepath.Join(r.undoPath(), "receipt.json"), 65536)
			if e != nil || c.Decode(b, &rec) != nil || rec.Action != "UNDO" || rec.Previous != r.ReceiptSHA || rec.Outcome != "RESTORED" {
				return invalidHistory
			}
			r.restored = true
		} else if !os.IsNotExist(e) {
			return invalidHistory
		}
		j.runs = append(j.runs, r)
	}
	return nil
}

// Resolve the parent once. Preserve the final component so bundle.File always
// rejects symbolic links, even if they point at the expected bytes.
func diskPath(path string) (string, error) {
	p, e := filepath.Abs(path)
	if e != nil || !utf8.ValidString(p) {
		return "", bundle.ErrIO
	}
	release, e := bundle.PinPath(filepath.Dir(p))
	if e != nil {
		return "", bundle.ErrIO
	}
	defer release()
	dir, e := filepath.EvalSymlinks(filepath.Dir(p))
	if e != nil {
		return "", bundle.ErrIO
	}
	return filepath.Join(dir, filepath.Base(p)), nil
}

func saveFix(ctx context.Context, src, output string, raw []byte, files engine.Bundle, batchSize int) (record, error) {
	var r record
	in, e := diskPath(src)
	if e != nil {
		return r, e
	}
	out, e := diskPath(output)
	if e != nil {
		return r, e
	}
	if _, e = os.Lstat(out); !os.IsNotExist(e) {
		return r, conflict
	}
	j, e := openJournal(true)
	if e != nil {
		return r, e
	}
	defer j.close()
	if strings.EqualFold(filepath.VolumeName(j.root), filepath.VolumeName(out)) {
		if rel, err := filepath.Rel(filepath.Dir(j.root), out); err != nil || filepath.IsLocal(rel) {
			return r, conflict
		}
	}
	n := 0
	if count := len(j.runs); count > 0 {
		n, _ = strconv.Atoi(j.runs[count-1].ID[:8])
	}
	if n >= 99999999 {
		return r, invalidHistory
	}
	r.historyMeta = historyMeta{Source: in, Revision: out, Created: time.Now().UTC().Format(time.RFC3339Nano), ReceiptSHA: c.Digest(files["receipt.json"]), BatchSize: batchSize}
	meta, e := c.Encode(r.historyMeta)
	if e != nil || len(meta) > 65536 {
		return r, bundle.ErrIO
	}
	r.ID = fmt.Sprintf("%08d-%s", n+1, c.Digest(meta)[:16])
	r.dir = filepath.Join(j.root, ".pending-"+rand.Text())
	if e = bundle.MkdirPrivate(r.dir); e != nil {
		return r, bundle.ErrIO
	}
	// Only this newly created private record is eligible for rollback. Never
	// remove a published file, even on a durability error after the rename.
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(r.dir)
		}
	}()
	if e = bundle.SaveBundle(r.bundlePath(), files); e != nil {
		return r, e
	}
	if e = bundle.Save(filepath.Join(r.dir, "record.json"), meta); e != nil {
		return r, e
	}
	if !unchanged(in, raw, c.MaxSource) {
		return r, changed
	}
	if ctx.Err() != nil {
		return r, engine.ErrRun
	}
	target := filepath.Join(j.root, r.ID)
	if _, err := os.Lstat(target); !os.IsNotExist(err) || publishRecord(r.dir, target) != nil {
		return r, bundle.ErrIO
	}
	r.dir = target
	if runtime.GOOS != "windows" && j.lock.Sync() != nil {
		return r, bundle.ErrIO
	}
	e = bundle.Save(out, files["revised.json"])
	keep = e == nil || errors.Is(e, bundle.ErrCommitted)
	if errors.Is(e, bundle.ErrIO) {
		return r, conflict
	}
	return r, e
}

func (j *journal) selectRun(id string) (record, error) {
	for i := len(j.runs) - 1; i >= 0; i-- {
		r := j.runs[i]
		if id != "" && r.ID != id {
			continue
		}
		if r.restored {
			if id != "" {
				return record{}, workflowError{"ALREADY_RESTORED", "This fix has already been restored."}
			}
			continue
		}
		for _, later := range j.runs[i+1:] {
			if !later.restored && sameRevision(later.Source, r.Revision) {
				return record{}, workflowError{"DEPENDENT_FIX", "Undo the newer fix based on this revision first. See ehbom history."}
			}
		}
		return r, nil
	}
	if id != "" {
		return record{}, workflowError{"UNKNOWN_FIX", "Unknown fix ID in this working directory. See ehbom history."}
	}
	return record{}, noFix
}

func sameRevision(a, b string) bool {
	if a == b {
		return true
	}
	left, err := os.Lstat(a)
	right, other := os.Lstat(b)
	return err == nil && other == nil && os.SameFile(left, right)
}

func (o options) history(ctx context.Context, out io.Writer) (any, int, error) {
	j, e := openJournal(false)
	if e != nil {
		return nil, 5, e
	}
	defer j.close()
	jsonMode := o.values["json"] != ""
	if o.command == "history" {
		rows := make([]any, 0, len(j.runs))
		if !jsonMode && len(j.runs) == 0 {
			fmt.Fprintln(out, "No interactive fixes in this working directory.")
		}
		if !jsonMode && len(j.runs) > 0 {
			fmt.Fprintf(out, "Private history  %q\n", j.root)
		}
		for i := len(j.runs) - 1; i >= 0; i-- {
			r := j.runs[i]
			state := "ACTIVE"
			if r.restored {
				state = "RESTORED"
			}
			row := c.Object{"id": r.ID, "state": state, "created": r.Created}
			if r.BatchSize > 1 {
				row["batchSize"] = r.BatchSize
			}
			rows = append(rows, row)
			if !jsonMode {
				fmt.Fprintf(out, "\n%s  %-8s  %s\n  %q -> %q\n  Bundle  %q\n", r.ID, state, r.Created, r.Source, r.Revision, r.bundlePath())
				if r.BatchSize > 1 {
					fmt.Fprintf(out, "  Batch   %d repairs in one revision\n", r.BatchSize)
				}
				if r.restored {
					fmt.Fprintf(out, "  Restored  %q\n", filepath.Join(r.undoPath(), "working.json"))
				}
			}
		}
		if jsonMode {
			return c.Object{"kind": "history", "runs": rows}, 0, nil
		}
		return nil, 0, nil
	}
	r, e := j.selectRun(o.values["id"])
	if e != nil {
		return nil, 5, e
	}
	original, e := bundle.File(r.Source, c.MaxSource)
	if e != nil {
		return nil, 5, changed
	}
	files, e := bundle.Load(r.bundlePath())
	if e != nil || c.Digest(files["receipt.json"]) != r.ReceiptSHA {
		return nil, 5, invalidHistory
	}
	var applied c.Receipt
	if c.Decode(files["receipt.json"], &applied) != nil || applied.Source != c.Identify(original) || !unchanged(r.Revision, files["revised.json"], c.MaxSource) {
		return nil, 5, changed
	}
	restored, e := engine.Undo(ctx, original, files)
	if e != nil {
		if errors.Is(e, engine.ErrBundle) {
			return nil, 5, workflowError{"INVALID_BUNDLE", "The saved bundle could not be verified against the original. No files were restored."}
		}
		return nil, 5, e
	}
	if ctx.Err() != nil {
		return nil, 4, engine.ErrRun
	}
	if !bytes.Equal(restored["working.json"], original) || !unchanged(r.Source, original, c.MaxSource) || !unchanged(r.Revision, files["revised.json"], c.MaxSource) {
		return nil, 5, changed
	}
	if e = bundle.SaveBundle(r.undoPath(), restored); e != nil {
		return nil, 2, e
	}
	if jsonMode {
		var rec c.Receipt
		if c.Decode(restored["receipt.json"], &rec) != nil {
			return nil, 5, engine.ErrBundle
		}
		return c.Object{"kind": "receipt-summary", "id": r.ID, "action": rec.Action, "outcome": rec.Outcome, "gate": rec.Gate}, 0, nil
	}
	if e = showChange(out, files["after.json"], restored); e != nil {
		return nil, 2, e
	}
	if r.BatchSize > 1 {
		fmt.Fprintf(out, "Restored the original bytes for all %d repairs.\n", r.BatchSize)
	}
	_, e = fmt.Fprintf(out, "Fix ID    %s\nRestored  %q\nOriginal and revision preserved.\n", r.ID, filepath.Join(r.undoPath(), "working.json"))
	if e != nil {
		return nil, 2, bundle.ErrIO
	}
	return nil, 0, nil
}
