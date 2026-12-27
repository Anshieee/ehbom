package cli

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	c "github.com/embedharbor/ehbom/pkg/contract"
)

// Summarize verified assessments in action order. Undo goes from the revised
// assessment back to the original. Count rules once, never evidence locations.
func changeSummary(w io.Writer, before, after c.Report, receipt c.Receipt) error {
	var b strings.Builder
	fmt.Fprintf(&b, "\n%s  %s\nReassessment  (before -> after)\n", changeLabel(receipt.Action), changeLabel(receipt.Outcome))
	for _, profile := range after.Run.Scope.Profiles {
		old, now := obj(before.Assessment[profile]), obj(after.Assessment[profile])
		fmt.Fprintf(&b, "  %-8s %s -> %s\n", strings.ToUpper(changeLabel(profile)), changeLabel(text(old["status"])), changeLabel(text(now["status"])))
		left, right := checkSnapshot(profile, old), checkSnapshot(profile, now)
		if len(left.checks)+len(right.checks) == 0 {
			continue
		}
		var counts []string
		for _, stat := range []struct{ key, label string }{
			{"PASSED", "Passed"}, {"FAILED", "Failed"}, {"NOT_ASSESSED", "Not assessed"},
			{"REVIEW_REQUIRED", "Review required"}, {"WARNING", "Warnings"},
			{"NOT_EVALUATED", "Not evaluated"}, {"NOT_APPLICABLE", "Not applicable"},
		} {
			a, z := left.counts[stat.key], right.counts[stat.key]
			if a+z > 0 || stat.key == "PASSED" || stat.key == "FAILED" {
				counts = append(counts, fmt.Sprintf("%s %d -> %d", stat.label, a, z))
			}
		}
		for line := range slices.Chunk(counts, 3) {
			fmt.Fprintf(&b, "    %s\n", strings.Join(line, "   "))
		}
		printRuleChanges(&b, left, right)
	}
	fmt.Fprintf(&b, "Overall decision  %s\n", changeLabel(after.Gate))
	_, err := io.WriteString(w, b.String())
	return err
}

type changeCheck struct{ title, status string }
type changeSet struct {
	checks map[string]changeCheck
	counts map[string]int
}

func checkSnapshot(profile string, section c.Object) changeSet {
	set := changeSet{map[string]changeCheck{}, map[string]int{}}
	if profile == "format" {
		for name, status := range obj(section["checks"]) {
			set.checks[name] = changeCheck{"", text(status)}
		}
	} else {
		rows, id := "rules", "id"
		if profile == "cisa" {
			rows = "requirements"
		} else if profile == "bsi" {
			id = "code"
		}
		for _, item := range list(section[rows]) {
			r := obj(item)
			set.checks[text(r[id])] = changeCheck{text(r["title"]), text(r["status"])}
		}
	}
	for _, row := range set.checks {
		set.counts[row.status]++
	}
	return set
}

func printRuleChanges(b *strings.Builder, left, right changeSet) {
	// BSI's rule inventory can change when the format becomes assessable.
	// Keep absent rows distinct from checks reported as NOT_ASSESSED.
	all := maps.Clone(left.checks)
	maps.Copy(all, right.checks)
	const limit = 8
	changed := 0
	var pending []string
	for _, id := range slices.Sorted(maps.Keys(all)) {
		from, to := left.checks[id].status, right.checks[id].status
		if to == "FAILED" || to == "REVIEW_REQUIRED" {
			pending = append(pending, changeLabel(id))
		}
		if from == to {
			continue
		}
		changed++
		if changed <= limit {
			label := strings.TrimSpace(changeLabel(id) + " " + changeLabel(all[id].title))
			if from == "" {
				from = "not listed"
			}
			if to == "" {
				to = "not listed"
			}
			fmt.Fprintf(b, "    %s  %s -> %s\n", label, changeLabel(from), changeLabel(to))
		}
	}
	if changed > limit {
		fmt.Fprintf(b, "    ... %d more status changes in the detailed reports\n", changed-limit)
	}
	if len(pending) > 0 {
		if len(pending) > limit {
			pending = append(pending[:limit], fmt.Sprintf("%d more", len(pending)-limit))
		}
		fmt.Fprintf(b, "    Failed or awaiting review  %s\n", strings.Join(pending, ", "))
	}
}

func changeLabel(s string) string {
	if len(s) > 96 {
		s = s[:96] + "..."
	}
	q := strconv.QuoteToASCII(s)
	return q[1 : len(q)-1]
}
