package profile

import (
	"fmt"
	"testing"

	"github.com/embedharbor/ehbom/internal/format"
)

func TestNoCycloneDXInventory(t *testing.T) {
	for _, version := range []string{"1.4", "1.5", "1.6", "1.7"} {
		for i, fields := range []string{"", `,"components":[]`, `,"metadata":{"component":{"type":"library","name":"demo"}}`} {
			src := []byte(fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"%s","version":1%s}`, version, fields))
			out, err := Assess(src, format.Validate(src), []string{"cisa"}, false)
			if err != nil {
				t.Fatal(err)
			}
			rows := arr(obj(out["cisa"])["requirements"])
			for _, index := range []int{8, 10} {
				row := obj(rows[index])
				if i == 2 {
					if (index == 8 && row["status"] != "NOT_ASSESSED") || (index == 10 && row["status"] != "PASSED") {
						t.Fatalf("root lost %s %d", version, index)
					}
					continue
				}
				list := arr(row["evidence"])
				if row["status"] != "FAILED" || len(list) != 1 || obj(list[0])["jsonPointer"] != nil || obj(list[0])["locationKind"] != "COMPONENT_LABEL" {
					t.Fatalf("empty inventory %s %d", version, index)
				}
			}
		}
	}
}
