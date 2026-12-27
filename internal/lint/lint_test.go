package lint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLint(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "lists"), 0o755)
	write(t, dir, "lists/w.txt", "www\n")
	good := `format: 1
id: dns/ok
track: dns
title: Fine.
description: A world.
seed: 1
world:
  zones:
    - name: t.test
      records:
        - {name: www, type: A, value: 192.0.2.1}
  resolvers:
    - {name: honest, ip: 10.77.0.2}
input:
  wordlist: lists/w.txt
selftest:
  - {query: www.t.test, via: honest, expect: 192.0.2.1}
`
	write(t, dir, "dns/ok.yaml", good)
	write(t, dir, "dns/zcopy.yaml", good)
	write(t, dir, "dns/empty.yaml", strings.NewReplacer("id: dns/ok", "id: dns/empty", "        - {name: www, type: A, value: 192.0.2.1}\n", "", "  - {query: www.t.test, via: honest, expect: 192.0.2.1}\n", "").Replace(good))
	write(t, dir, "web/misplaced.yaml", strings.NewReplacer("id: dns/ok", "id: other/x", "format: 1\n", "", "title: Fine.\n", "").Replace(good))
	write(t, dir, "dns/future.yaml", strings.Replace(good, "format: 1", "format: 9", 1))
	write(t, dir, "dns/typo.yaml", strings.Replace(good, "seed: 1", "sead: 1", 1))
	write(t, dir, "adapters/a.yaml", "format: 1\nname: a\nrun: tool {nope} -o {out}/x\noutput: {file: x}\ntracks: [dns, teleport]\n")

	got := map[string][]string{}
	for _, i := range Files([]string{dir}) {
		rel, _ := filepath.Rel(dir, i.Path)
		level := "W"
		if i.Error {
			level = "E"
		}
		got[rel] = append(got[rel], level+" "+i.Msg)
	}
	want := map[string][]string{
		"dns/zcopy.yaml":     {"E id \"dns/ok\" is already used"},
		"dns/empty.yaml":     {"E there is nothing for a tool to find", "W no self-test probes"},
		"web/misplaced.yaml": {"W add \"format: 1\"", "W the file is in web/", "W no title", "W track \"dns\"|W id \"other/x\""},
		"dns/future.yaml":    {"E format 9 is newer"},
		"dns/typo.yaml":      {"E ", "sead"},
		"adapters/a.yaml":    {"E unknown placeholder {nope}", "W track \"teleport\"", "W no version", "W no timeout"},
	}
	for file, wants := range want {
		all := strings.Join(got[file], "\n")
		for _, w := range wants {
			ok := false
			for _, alt := range strings.Split(w, "|") {
				ok = ok || strings.Contains(all, alt)
			}
			if !ok {
				t.Errorf("%s: expected %q in:\n%s", file, w, all)
			}
		}
	}
	if len(got["dns/ok.yaml"]) != 0 {
		t.Errorf("a good file got issues: %v", got["dns/ok.yaml"])
	}
}
