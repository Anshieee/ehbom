package engine

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/embedharbor/ehbom/internal/repair"
	c "github.com/embedharbor/ehbom/pkg/contract"
)

var digestPattern = regexp.MustCompile("^[a-f0-9]{64}$")
var ErrApproval = errors.New("APPROVAL_REQUIRED")

type Bundle map[string][]byte

func Plan(ctx context.Context, src, facts []byte, scope c.Scope) (c.Plan, error) {
	p, _, _, e := propose(ctx, src, facts, scope)
	return p, e
}

func propose(ctx context.Context, src, facts []byte, s c.Scope) (c.Plan, c.Report, []byte, error) {
	var p c.Plan
	before, e := Validate(ctx, src, s)
	if e != nil {
		return p, before, nil, e
	}
	if s.DetachedSignature || Protected(facts) || len(facts) > c.MaxFacts {
		return p, before, nil, ErrSource
	}
	if before.Execution == "INCOMPLETE" {
		return p, before, nil, ErrRun
	}
	var candidate []byte
	var proposal object
	if bytes.HasPrefix(bytes.TrimSpace(facts), []byte("[")) {
		candidate, proposal, e = repair.ProposeBatch(ctx, src, facts, before.Assessment)
	} else {
		candidate, proposal, e = repair.Propose(src, facts, before.Assessment)
	}
	if e != nil {
		return p, before, nil, e
	}
	// Unsupported input stays read-only except a recognized spelling of an
	// otherwise supported CDX version (1.40 ... 1.70), confirmed by the user.
	if before.Execution == "UNSUPPORTED" && objectOf(proposal["intent"])["method"] != "CORRECT_SPEC_VERSION" {
		return p, before, nil, ErrRun
	}
	if len(candidate) == 0 || bytes.Equal(candidate, src) || Protected(candidate) {
		return p, before, nil, ErrPlan
	}
	b, e := c.Encode(before)
	if e != nil {
		return p, before, nil, e
	}
	p = c.Plan{Kind: "plan", ContractVersion: c.Version, Run: before.Run, BeforeSHA: c.Digest(b), FactsSHA: c.Digest(facts), Output: c.Identify(candidate), Proposal: proposal}
	return p, before, candidate, nil
}

// Preview parses only a proposed plan. Its content is not trusted for execution.
func Preview(plan []byte) (c.Plan, error) {
	var p c.Plan
	if c.Decode(plan, &p) != nil || p.ContractVersion != c.Version || p.Kind != "plan" ||
		!digestPattern.MatchString(p.BeforeSHA) || !digestPattern.MatchString(p.Output.SHA256) || !digestPattern.MatchString(p.FactsSHA) ||
		p.Output.Bytes <= 0 || p.Output.Bytes > c.MaxSource || !validLock(p.Run) || p.Run.Scope.DetachedSignature || len(array(p.Proposal["operations"])) == 0 || Protected(plan) {
		return c.Plan{}, ErrPlan
	}
	if isBatch(p.Proposal) {
		if _, e := repair.BatchSteps(p.Proposal); e != nil {
			return c.Plan{}, ErrPlan
		}
	} else if _, present := p.Proposal["items"]; present {
		return c.Plan{}, ErrPlan
	}
	return p, nil
}

func isBatch(p object) bool { return objectOf(p["intent"])["method"] == "BATCH" }

func proposalSteps(proposal object) []object {
	if !isBatch(proposal) {
		return []object{proposal}
	}
	steps, _ := repair.BatchSteps(proposal)
	return steps
}

// A corrected BOM locator can change the BSI role of just this component.
// Do not waive any other owner's checks or treat an unknown result as N/A.
func linkedRole(before, after c.Report, proposal object, key string) bool {
	if isBatch(proposal) {
		for _, step := range proposalSteps(proposal) {
			if linkedRole(before, after, step, key) {
				return true
			}
		}
		return false
	}
	intent := objectOf(proposal["intent"])
	if intent["method"] != "ENTER_BOM_URL" || !strings.HasPrefix(key, "bsi:") {
		return false
	}
	owner, _, ok := strings.Cut(str(objectOf(intent["target"])["pointer"]), "/externalReferences/")
	if !ok || owner == "" {
		return false
	}
	check := func(r c.Report, want string) bool {
		for _, v := range array(objectOf(r.Assessment["bsi"])["rules"]) {
			rule := objectOf(v)
			if "bsi:"+str(rule["code"]) != key {
				continue
			}
			checks := array(rule["checks"])
			if len(checks) == 0 || rule["status"] != want {
				return false
			}
			for _, ch := range checks {
				item := objectOf(ch)
				if item["owner"] != owner || item["status"] != want {
					return false
				}
			}
			return true
		}
		return false
	}
	return check(before, "PASSED") && check(after, "NOT_APPLICABLE")
}

// A formerly rejected BSI document may reach its content rules for the
// first time. List these explicitly without suppressing any actual failure.
func changes(before, after c.Report, proposal object) ([]string, []string, bool) {
	var retired []string
	now := map[string]string{}
	for _, row := range rows(after.Assessment) {
		now[row.Key] = row.Status
	}
	previous := map[string]string{}
	for _, row := range rows(before.Assessment) {
		previous[row.Key] = row.Status
		if row.Status == "PASSED" && now[row.Key] != "PASSED" {
			if now[row.Key] == "NOT_APPLICABLE" && linkedRole(before, after, proposal, row.Key) {
				retired = append(retired, row.Key)
				continue
			}
			return nil, nil, true
		}
	}
	admitted := objectOf(before.Assessment["bsi"])["status"] == "FORMAT_REJECTED" &&
		objectOf(after.Assessment["format"])["status"] == "VALID" &&
		objectOf(after.Assessment["bsi"])["status"] == "PARTIAL" &&
		(previous["bsi:format-version"] == "FAILED" || previous["bsi:format-validity"] == "FAILED") &&
		now["bsi:format-version"] == "" && now["bsi:format-validity"] == "" && now["bsi:format"] == "PASSED"
	var fresh []string
	for key, status := range now {
		// The format error prevented CRA assessment. A newly surfaced
		// review requirement remains a file-level BLOCK, not a regression.
		if strings.HasPrefix(key, "cra:") && previous[key] == "NOT_ASSESSED" && status == "REVIEW_REQUIRED" &&
			objectOf(before.Assessment["format"])["status"] == "INVALID" && objectOf(after.Assessment["format"])["status"] == "VALID" {
			fresh = append(fresh, key)
			continue
		}
		if admitted && strings.HasPrefix(key, "bsi:") && previous[key] == "" {
			fresh = append(fresh, key)
			continue
		}
		if (status == "FAILED" && previous[key] != "FAILED") || (status == "REVIEW_REQUIRED" && previous[key] != "REVIEW_REQUIRED" && previous[key] != "FAILED") {
			return nil, nil, true
		}
	}
	slices.Sort(fresh)
	return fresh, retired, false
}

func Reassess(ctx context.Context, before c.Report, p c.Plan, candidate []byte) (c.Report, error) {
	var zero c.Report
	if c.Identify(candidate) != p.Output || !equal(before.Run, p.Run) {
		return zero, ErrPlan
	}
	data, err := c.Encode(before)
	if err != nil || c.Digest(data) != p.BeforeSHA {
		return zero, ErrPlan
	}
	after, e := Validate(ctx, candidate, p.Run.Scope)
	if e != nil {
		return zero, e
	}
	if after.Execution != "COMPLETE" {
		return zero, ErrRun
	}
	_, _, regressed := changes(before, after, p.Proposal)
	steps := proposalSteps(p.Proposal)
	if objectOf(after.Assessment["format"])["status"] != "VALID" || regressed || len(steps) == 0 {
		return zero, ErrVerification
	}
	for i, step := range steps {
		if repair.Verify(before.Assessment, after.Assessment, step) != nil {
			if len(steps) > 1 {
				return zero, &repair.BatchError{Item: i + 1, Err: ErrVerification}
			}
			return zero, ErrVerification
		}
	}
	lock, err := c.Encode(before.Run)
	if err != nil {
		return zero, err
	}
	after.Run.Parent = c.Digest(lock)
	return after, nil
}

// Apply always derives the edits again. Even a fully self-consistent
// caller-supplied proposal cannot turn this into a general JSON writer.
func Apply(ctx context.Context, src, facts, plan []byte, accept string) (Bundle, error) {
	if !digestPattern.MatchString(accept) || accept != c.Digest(plan) {
		return nil, ErrApproval
	}
	supplied, e := Preview(plan)
	if e != nil || CheckLock(src, supplied.Run) != nil || c.Digest(facts) != supplied.FactsSHA {
		return nil, ErrPlan
	}
	p, before, candidate, err := propose(ctx, src, facts, supplied.Run.Scope)
	if err != nil {
		return nil, err
	}
	canonical, err := c.Encode(p)
	if err != nil || !bytes.Equal(canonical, plan) {
		return nil, ErrPlan
	}
	after, err := Reassess(ctx, before, p, candidate)
	if err != nil {
		return nil, err
	}
	return applied(before, after, candidate, plan, p)
}

func applied(before, after c.Report, candidate, plan []byte, p c.Plan) (Bundle, error) {
	out := Bundle{"revised.json": candidate, "plan.json": plan}
	for name, v := range map[string]any{"before.json": before, "after.json": after, "run.lock.json": before.Run, "after.lock.json": after.Run} {
		b, e := c.Encode(v)
		if e != nil {
			return nil, e
		}
		out[name] = b
	}
	receipt := c.Receipt{Kind: "receipt", ContractVersion: c.Version, Action: "APPLY", Source: before.Run.Source, Output: after.Run.Source,
		PlanSHA: c.Digest(plan), BeforeSHA: c.Digest(out["before.json"]), AfterSHA: c.Digest(out["after.json"]), LockSHA: c.Digest(out["run.lock.json"]),
		OutputLockSHA: c.Digest(out["after.lock.json"]), Outcome: "RESOLVED", Gate: after.Gate}
	receipt.NewlyAssessed, receipt.NoLongerApplicable, _ = changes(before, after, p.Proposal)
	for _, step := range proposalSteps(p.Proposal) {
		if objectOf(step["intent"])["method"] == "ENTER_BOM_URL" {
			receipt.Outcome = "LOCATOR_CORRECTED"
		}
	}
	if p.Proposal["outcome"] == "EDIT_ONLY" {
		receipt.Outcome = "EDIT_ONLY"
	}
	b, e := c.Encode(receipt)
	if e != nil {
		return nil, e
	}
	out["receipt.json"] = b
	return out, nil
}

// VerifyBundle independently reassesses both sides and reconstructs every
// byte of the records. Never run operations imported from a bundle.
func VerifyBundle(ctx context.Context, original []byte, files Bundle) (c.Report, error) {
	p, e := Preview(files["plan.json"])
	if e != nil || CheckLock(original, p.Run) != nil || p.Run.Scope.DetachedSignature {
		return c.Report{}, ErrBundle
	}
	before, e := Validate(ctx, original, p.Run.Scope)
	if e != nil {
		return c.Report{}, e
	}
	candidate := files["revised.json"]
	after, e := Reassess(ctx, before, p, candidate)
	if e != nil {
		return c.Report{}, ErrBundle
	}
	expected, e := applied(before, after, candidate, files["plan.json"], p)
	if e != nil || len(expected) != len(files) {
		return c.Report{}, ErrBundle
	}
	for k, b := range expected {
		if !bytes.Equal(files[k], b) {
			return c.Report{}, ErrBundle
		}
	}
	return after, nil
}

// Undo restores the immutable original after checking the entire chain.
func Undo(ctx context.Context, original []byte, files Bundle) (Bundle, error) {
	if _, err := VerifyBundle(ctx, original, files); err != nil {
		return nil, err
	}
	var originalReport c.Report
	if c.Decode(files["before.json"], &originalReport) != nil {
		return nil, ErrBundle
	}
	gate := originalReport.Gate
	var applied c.Receipt
	if c.Decode(files["receipt.json"], &applied) != nil {
		return nil, ErrBundle
	}
	receipt := c.Receipt{Kind: "receipt", ContractVersion: c.Version, Action: "UNDO", Source: applied.Output, Output: applied.Source,
		PlanSHA: c.Digest(files["plan.json"]), BeforeSHA: c.Digest(files["after.json"]), AfterSHA: applied.BeforeSHA, LockSHA: c.Digest(files["after.lock.json"]),
		OutputLockSHA: c.Digest(files["run.lock.json"]), Previous: c.Digest(files["receipt.json"]), Outcome: "RESTORED", Gate: gate}
	record, e := c.Encode(receipt)
	if e != nil {
		return nil, e
	}
	return Bundle{"working.json": bytes.Clone(original), "after.json": files["before.json"], "run.lock.json": files["run.lock.json"], "receipt.json": record}, nil
}

// A replay never retargets facts across shifted indexes. A skipped operation
// invalidates subsequent plans unless the retained source binding still holds.
type Step struct {
	Facts, Plan []byte
	Approval    string
}

func Replay(ctx context.Context, src []byte, steps []Step) (Bundle, error) {
	if len(steps) == 0 || len(steps) > 100 {
		return nil, ErrPlan
	}
	var last Bundle
	for _, s := range steps {
		next, e := Apply(ctx, src, s.Facts, s.Plan, s.Approval)
		if e != nil {
			return nil, e
		}
		last = next
		src = last["revised.json"]
	}
	return last, nil
}
