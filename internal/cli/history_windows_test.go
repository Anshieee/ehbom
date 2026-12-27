package cli

import (
	"path/filepath"
	"testing"

	"github.com/embedharbor/ehbom/internal/bundle"
	"golang.org/x/sys/windows"
)

func exposeDirectory(t *testing.T, path string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")(A;;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(`\\?\`+path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestHistoryPrivateACL(t *testing.T) {
	interactiveHome(t)
	interaction(t, 0, "1\r\nHP\r\ny\r\n", "fix", "author.json", "--interactive")
	r := records(t, 1)[0]
	for _, path := range []string{r.dir, r.bundlePath(), r.Revision, filepath.Join(r.dir, "record.json"), filepath.Join(r.bundlePath(), "receipt.json")} {
		if !bundle.Private(path) {
			t.Errorf("expected private ACL on %s", path)
		}
	}
}
