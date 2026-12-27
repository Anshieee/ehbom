package format

import (
	"os"
	"path/filepath"
	"testing"
)

// The standalone suite uses only public, synthetic examples in this module.
func TestBundledFormatExamples(t *testing.T) {
	for _, name := range []string{"cdx14", "cdx15", "author", "cdx17", "spdx-valid", "spdx3"} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			if got := Validate(raw)["status"]; got != "VALID" {
				t.Fatalf("format status %v, want VALID", got)
			}
		})
	}
}
