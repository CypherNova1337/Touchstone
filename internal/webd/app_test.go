package webd

import (
	"net/http/httptest"
	"testing"
)

func TestQueryValueKeepsSemicolons(t *testing.T) {
	r := httptest.NewRequest("GET", "/files?page=1&dir=backups;cat%20/etc/passwd&x=%ZZ", nil)
	if v, ok := queryValue(r, "dir"); !ok || v != "backups;cat /etc/passwd" {
		t.Fatalf("got %q %v", v, ok)
	}
	if v, ok := queryValue(r, "x"); !ok || v != "%ZZ" {
		t.Fatalf("a bad escape should come through as sent, got %q %v", v, ok)
	}
	if _, ok := queryValue(r, "missing"); ok {
		t.Fatal("found a parameter that isn't there")
	}
}

func TestXSSEscapes(t *testing.T) {
	for how, want := range map[string]string{
		"":             `<a href='x'>"`,
		"html":         `&lt;a href=&#39;x&#39;&gt;&#34;`,
		"angle":        `&lt;a href='x'&gt;"`,
		"slashes":      `<a href=\'x\'>\"`,
		"strip-script": `<a href='x'>"`,
	} {
		if got := xssEscape(`<a href='x'>"`, how); got != want {
			t.Errorf("%q: got %s, want %s", how, got, want)
		}
	}
	if got := xssEscape("<scr<SCRIPTipt>alert(1)</script>", "strip-script"); got != "<script>alert(1)>" {
		t.Errorf("stripping once leaves a nested tag: got %s", got)
	}
}
