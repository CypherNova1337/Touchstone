package adapter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, body string) (*Adapter, error) {
	p := filepath.Join(t.TempDir(), "a.yaml")
	os.WriteFile(p, []byte(body), 0o644)
	return Load(p)
}

func TestAdapterValidation(t *testing.T) {
	good := "name: tool\nrun: tool -d {domain} -o {out}/found.txt\noutput: {file: found.txt}\n"
	if _, err := load(t, good); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"traversal in name":   strings.Replace(good, "name: tool", "name: ../../x", 1),
		"output outside out":  strings.Replace(good, "file: found.txt", "file: ../../etc/passwd", 1),
		"image with a flag":   good + "image: --privileged\n",
		"image with a space":  good + "image: \"alpine; rm -rf /\"\n",
		"unknown placeholder": strings.Replace(good, "{domain}", "{domian}", 1),
	} {
		a, err := load(t, body)
		if err == nil && name == "unknown placeholder" {
			_, err = a.Expand(map[string]string{"domain": "x", "out": "/out"})
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
