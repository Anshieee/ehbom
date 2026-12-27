package repair

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// Render only the paths selected by trusted actions. Retain the ordering and
// numeric spelling of original declarations. Unchanged subtrees never pass
// through a typed SBOM serializer that could discard unknown properties.
// The caller compares the entire parsed result with the independently mutated
// document, so rendering cannot silently add edits to a plan.
func render(raw []byte, ops []any) ([]byte, error) {
	source := bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	d := json.NewDecoder(bytes.NewReader(source))
	d.UseNumber()
	var b bytes.Buffer
	escape := strings.NewReplacer("~", "~0", "/", "~1")
	var write func(string) error
	write = func(path string) error {
		var replace object
		nested := false
		for _, v := range ops {
			op := obj(v)
			p := str(op["path"])
			if path == p {
				replace = op
				break
			}
			if strings.HasPrefix(p, path+"/") {
				nested = true
			}
		}
		if replace != nil || !nested {
			var original json.RawMessage
			if err := d.Decode(&original); err != nil {
				return err
			}
			if replace != nil {
				return encode(&b, replace["value"])
			}
			return json.Compact(&b, original)
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'):
			b.WriteByte('{')
			empty := true
			key := func(name string) error {
				if !empty {
					b.WriteByte(',')
				}
				empty = false
				if err := encode(&b, name); err != nil {
					return err
				}
				b.WriteByte(':')
				return nil
			}
			for d.More() {
				token, err := d.Token()
				if err != nil {
					return err
				}
				name := str(token)
				next := path + "/" + escape.Replace(name)
				remove := false
				for _, v := range ops {
					if op := obj(v); op["path"] == next && op["op"] == "remove" {
						remove = true
						break
					}
				}
				if remove {
					var discard json.RawMessage
					if err := d.Decode(&discard); err != nil {
						return err
					}
					continue
				}
				if err := key(name); err != nil {
					return err
				}
				if err := write(next); err != nil {
					return err
				}
			}
			for _, v := range ops {
				op := obj(v)
				p, k := parent(str(op["path"]))
				if op["op"] == "add" && p == path {
					if err := key(k); err != nil {
						return err
					}
					if err := encode(&b, op["value"]); err != nil {
						return err
					}
				}
			}
			b.WriteByte('}')
		case json.Delim('['):
			b.WriteByte('[')
			i := 0
			for ; d.More(); i++ {
				if i > 0 {
					b.WriteByte(',')
				}
				if err := write(path + "/" + strconv.Itoa(i)); err != nil {
					return err
				}
			}
			for _, v := range ops {
				op := obj(v)
				if op["op"] == "add" && op["path"] == path+"/"+strconv.Itoa(i) {
					if i > 0 {
						b.WriteByte(',')
					}
					if err := encode(&b, op["value"]); err != nil {
						return err
					}
					i++
				}
			}
			b.WriteByte(']')
		default:
			return errTarget
		}
		_, err = d.Token()
		return err
	}
	if err := write(""); err != nil {
		return nil, err
	}
	// The shared editor emits compact JSON for revised documents. Keep
	// original spacing and trailing line breaks only in the immutable source.
	return b.Bytes(), nil
}
func encode(b *bytes.Buffer, v any) error {
	enc := json.NewEncoder(b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	b.Truncate(b.Len() - 1)
	return nil
}
