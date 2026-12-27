package cli

import (
	"os"

	"github.com/embedharbor/ehbom/internal/bundle"
	"golang.org/x/sys/windows"
)

func privateDir(path string, fi os.FileInfo) bool {
	return fi.IsDir() && bundle.Private(path)
}

// Keep the per-workspace lock beside the records directory. A handle with
// no sharing is process-exclusive and the OS releases it even on a crash.
// The lock file holds no content and need not be removed between commands.
func lockHistory(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(`\\?\` + path + ".lock")
	if err != nil {
		return nil, bundle.ErrIO
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err == windows.ERROR_SHARING_VIOLATION {
		return nil, workflowError{"HISTORY_BUSY", "Cannot lock private history. Wait for the other operation and retry."}
	}
	if err != nil {
		return nil, bundle.ErrIO
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 || info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		windows.CloseHandle(h)
		return nil, invalidHistory
	}
	return os.NewFile(uintptr(h), path+".lock"), nil
}

func publishRecord(from, to string) error { return bundle.MoveExclusive(from, to) }
