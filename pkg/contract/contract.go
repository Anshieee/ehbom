// Package contract defines the local, versioned ehbom wire protocol.
// Reports, locks, plans and receipts are sensitive. Summary is safe for CI logs.
package contract

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	Version   = 1
	MaxSource = 20_000_000
	MaxRecord = 64_000_000
	MaxFacts  = 2_000_000
	MaxBatch  = 32
)

type Object = map[string]any

type Source struct {
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}
type Scope struct {
	Profiles          []string `json:"profiles"`
	Strict            bool     `json:"strictEmbeddedSignature"`
	Policy            string   `json:"policy"`
	DetachedSignature bool     `json:"detachedSignature"`
}
type Lock struct {
	ContractVersion int    `json:"contractVersion"`
	Kind            string `json:"kind"`
	Source          Source `json:"source"`
	Scope           Scope  `json:"scope"`
	Core            string `json:"core"`
	Rules           string `json:"rules"`
	Resources       string `json:"resources"`
	Limits          string `json:"limits"`
	Parent          string `json:"parentLockSha256,omitempty"`
}
type Report struct {
	ContractVersion int    `json:"contractVersion"`
	Kind            string `json:"kind"`
	Command         string `json:"command"`
	Run             Lock   `json:"run"`
	Execution       string `json:"execution"`
	Gate            string `json:"gate"`
	Exit            int    `json:"exitCode"`
	Assessment      Object `json:"assessment"`
}
type Plan struct {
	ContractVersion int    `json:"contractVersion"`
	Kind            string `json:"kind"`
	Run             Lock   `json:"run"`
	BeforeSHA       string `json:"beforeSha256"`
	FactsSHA        string `json:"factsSha256"`
	Output          Source `json:"output"`
	Proposal        Object `json:"proposal"`
}
type Receipt struct {
	NoLongerApplicable []string `json:"noLongerApplicable,omitempty"`
	NewlyAssessed      []string `json:"newlyAssessed,omitempty"`
	ContractVersion    int      `json:"contractVersion"`
	Kind               string   `json:"kind"`
	Action             string   `json:"action"`
	Source             Source   `json:"source"`
	Output             Source   `json:"output"`
	PlanSHA            string   `json:"planSha256"`
	BeforeSHA          string   `json:"beforeSha256"`
	AfterSHA           string   `json:"afterSha256"`
	LockSHA            string   `json:"runLockSha256"`
	OutputLockSHA      string   `json:"outputLockSha256"`
	Previous           string   `json:"priorReceiptSha256,omitempty"`
	Outcome            string   `json:"outcome"`
	Gate               string   `json:"gate"`
}

func Digest(raw []byte) string   { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func Identify(raw []byte) Source { return Source{Digest(raw), len(raw)} }

// Encode defines the exact UTF-8 file representation of local protocol records.
func Encode(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil || len(b) >= MaxRecord {
		return nil, errors.New("RECORD_UNAVAILABLE")
	}
	return append(b, '\n'), nil
}

var ErrInvalid = errors.New("INVALID_RECORD")

// Read one finite JSON value. Reject duplicate keys before decoding into a
// struct, including keys that encoding/json would match case-insensitively.
func one(d *json.Decoder, depth int) error {
	if depth > 128 {
		return ErrInvalid
	}
	tok, e := d.Token()
	if e != nil {
		return ErrInvalid
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			s, ok := k.(string)
			if e != nil || !ok || len(s) > 4096 || seen[s] {
				return ErrInvalid
			}
			seen[s] = true
			if e = one(d, depth+1); e != nil {
				return e
			}
		}
		if t, e := d.Token(); e != nil || t != json.Delim('}') {
			return ErrInvalid
		}
	case json.Delim('['):
		for d.More() {
			if e = one(d, depth+1); e != nil {
				return e
			}
		}
		if t, e := d.Token(); e != nil || t != json.Delim(']') {
			return ErrInvalid
		}
	}
	return nil
}

func Decode(b []byte, dst any) error {
	if len(b) == 0 || len(b) > MaxRecord || !utf8.Valid(b) {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if one(d, 0) != nil {
		return ErrInvalid
	}
	if _, e := d.Token(); e != io.EOF {
		return ErrInvalid
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	d.UseNumber()
	if d.Decode(dst) != nil {
		return ErrInvalid
	}
	// Round-trip the parsed object independently to catch case-insensitive aliases,
	// missing fields and nulls that the Go struct decoder would otherwise accept.
	var original any
	d = json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(&original) != nil {
		return ErrInvalid
	}
	first, e := json.Marshal(original)
	if e != nil {
		return ErrInvalid
	}
	second, e := json.Marshal(dst)
	if e != nil {
		return ErrInvalid
	}
	var check any
	d = json.NewDecoder(bytes.NewReader(second))
	d.UseNumber()
	if d.Decode(&check) != nil {
		return ErrInvalid
	}
	normalized, e := json.Marshal(check)
	if e != nil || !bytes.Equal(first, normalized) {
		return ErrInvalid
	}
	return nil
}

func Selection(names []string, strict, detached bool) (Scope, error) {
	have := map[string]bool{"format": true}
	for _, s := range names {
		for _, name := range strings.Split(s, ",") {
			switch name {
			case "all":
				have["cisa"], have["bsi"], have["cra"] = true, true, true
			case "format", "cisa", "bsi", "cra":
				have[name] = true
			default:
				return Scope{}, errors.New("UNKNOWN_PROFILE")
			}
		}
	}
	if strict && !have["cisa"] {
		return Scope{}, errors.New("STRICT_REQUIRES_CISA")
	}
	scope := Scope{Strict: strict, DetachedSignature: detached, Policy: "required-checks-v1"}
	for _, n := range []string{"format", "cisa", "bsi", "cra"} {
		if have[n] {
			scope.Profiles = append(scope.Profiles, n)
		}
	}
	return scope, nil
}
