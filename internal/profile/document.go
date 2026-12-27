package profile

import "strings"

type Object = map[string]any
type Document struct {
	Raw             Object
	Format, Version string
	Encoding        string
	Components      []Object
	Root            Object
}

func obj(v any) Object               { m, _ := v.(map[string]any); return m }
func arr(v any) []any                { a, _ := v.([]any); return a }
func str(v any) string               { s, _ := v.(string); return s }
func text(m Object, k string) string { return str(m[k]) }
func (d *Document) Ref(c Object) string {
	if d.Format == "SPDX" {
		return text(c, "SPDXID")
	}
	return text(c, "bom-ref")
}
func (d *Document) VersionOf(c Object) string {
	if d.Format == "SPDX" {
		return text(c, "versionInfo")
	}
	return text(c, "version")
}
func (d *Document) PURL(c Object) string {
	if d.Format == "CycloneDX" {
		return text(c, "purl")
	}
	for _, e := range arr(c["externalRefs"]) {
		m := obj(e)
		if text(m, "referenceType") == "purl" {
			return text(m, "referenceLocator")
		}
	}
	return ""
}
func (d *Document) CPE(c Object) string {
	if d.Format == "CycloneDX" {
		return text(c, "cpe")
	}
	for _, e := range arr(c["externalRefs"]) {
		m := obj(e)
		if strings.HasPrefix(text(m, "referenceType"), "cpe") {
			return text(m, "referenceLocator")
		}
	}
	return ""
}
