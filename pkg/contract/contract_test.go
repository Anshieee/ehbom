package contract

import (
	"bytes"
	"strings"
	"testing"
)

func TestRecordBoundary(t *testing.T) {
	var v Source
	src := Identify([]byte("test"))
	raw, e := Encode(src)
	if e != nil || Decode(raw, &v) != nil || v != src {
		t.Fatal("round trip")
	}
	for _, bad := range []string{
		"", "null", "{", "{}", string(raw) + "{}", string([]byte{0xff}),
		`{"bytes":1,"sha256":"x","sha256":"y"}`, `{"bytes":1,"SHA256":"x"}`,
		`{"bytes":1,"sha256":"x","SHA256":"x"}`, `{"bytes":1,"sha256":null}`,
		`{"bytes":1,"sha256":"x","extra":false}`, `{"bytes":2.2,"sha256":"x"}`,
		`{"bytes":1,"sha256":"x","\u0073ha256":"x"}`,
	} {
		var out Source
		if Decode([]byte(bad), &out) == nil {
			t.Fatal("invalid record accepted")
		}
	}
	var anyValue any
	if Decode([]byte(strings.Repeat("[", 129)+"0"+strings.Repeat("]", 129)), &anyValue) == nil {
		t.Fatal("depth")
	}
	if Decode([]byte(`{"numbers":[1234567890123456789]}`), &anyValue) != nil {
		t.Fatal("numbers")
	}
	enc, _ := Encode(anyValue)
	if !bytes.Contains(enc, []byte("1234567890123456789")) {
		t.Fatal("precision")
	}
}

func TestScopeNormalization(t *testing.T) {
	for _, v := range [][]string{{"all"}, {"bsi,cra", "cisa,bsi"}} {
		s, e := Selection(v, true, false)
		if e != nil || strings.Join(s.Profiles, ",") != "format,cisa,bsi,cra" || !s.Strict {
			t.Fatal("scope")
		}
	}
	if _, e := Selection([]string{"format"}, true, false); e == nil {
		t.Fatal("strict without CISA")
	}
	if _, e := Selection([]string{"format,"}, false, false); e == nil {
		t.Fatal("invalid selection")
	}
}
