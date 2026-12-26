package scenario

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `id: t/sample
track: dns
seed: 7
world:
  zones:
    - name: target.test
      records:
        - {name: "{r0}", type: A, value: 192.0.2.1}
  resolvers:
    - {name: honest, ip: 10.77.0.2}
    - {name: bad, ip: 10.77.0.9, hijack_ip: 198.51.100.1}
input:
  wordlist: lists/w.txt
selftest:
  - {query: "{r0}.target.test", via: honest, expect: 192.0.2.1}
`

func write(t *testing.T) string {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "lists"), 0o755)
	os.WriteFile(filepath.Join(dir, "lists", "w.txt"), []byte("www\n{r0}\n"), 0o644)
	p := filepath.Join(dir, "s.yaml")
	os.WriteFile(p, []byte(sample), 0o644)
	return p
}

func TestSeedLabelsAndOffset(t *testing.T) {
	p := write(t)
	a, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := LoadWith(p, Options{SeedOffset: 1000})
	la, lb := a.World.Zones[0].Records[0].Name, b.World.Zones[0].Records[0].Name
	if strings.Contains(la, "{") || la == lb {
		t.Fatalf("labels not substituted or not reseeded: %q %q", la, lb)
	}
	if a.Wordlist[1] != la || b.Wordlist[1] != lb {
		t.Fatalf("wordlist must use the same labels: %v %v", a.Wordlist, b.Wordlist)
	}
	if b.Seed != a.Seed+1000 {
		t.Fatalf("seed %d", b.Seed)
	}
	again, _ := Load(p)
	if again.World.Zones[0].Records[0].Name != la {
		t.Fatal("same seed must give the same labels")
	}
}

func TestRemapKeepsHostNumbers(t *testing.T) {
	s, err := LoadWith(write(t), Options{Subnet: "10.201.7.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if s.World.Resolvers[0].IP != "10.201.7.2" || s.World.Resolvers[1].IP != "10.201.7.9" || s.Subnet != "10.201.7.0/24" {
		t.Fatalf("got %+v %s", s.World.Resolvers, s.Subnet)
	}
	if _, err := LoadWith(write(t), Options{Subnet: "10.201.0.0/16"}); err == nil {
		t.Fatal("different-size subnet should be refused")
	}
}

func TestTrustedFallsBackToHonest(t *testing.T) {
	s, _ := Load(write(t))
	tr := s.TrustedResolvers()
	if len(tr) != 1 || tr[0].Name != "honest" {
		t.Fatalf("%+v", tr)
	}
}

func TestValidationRejectsHostileScenarios(t *testing.T) {
	cases := map[string][2]string{
		"shell in domain":       {"input:\n  wordlist: lists/w.txt\n", "input:\n  domain: \"x.test;touch /tmp/pwned\"\n  wordlist: lists/w.txt\n"},
		"traversal in id":       {"id: t/sample", "id: \"..\""},
		"traversal in resolver": {"{name: honest, ip: 10.77.0.2}", "{name: \"../../etc\", ip: 10.77.0.2}"},
		"wordlist outside repo": {"wordlist: lists/w.txt", "wordlist: ../../../../etc/passwd"},
		"absolute wordlist":     {"wordlist: lists/w.txt", "wordlist: /etc/passwd"},
		"gateway address":       {"ip: 10.77.0.2}", "ip: 10.77.0.1}"},
		"duplicate address":     {"ip: 10.77.0.9,", "ip: 10.77.0.2,"},
		"bad record name":       {`{name: "{r0}", type: A`, `{name: "a b", type: A`},
		"A record not an IP":    {"value: 192.0.2.1}", "value: \"$(id)\"}"},
		"newline in seed":       {"input:\n", "input:\n  seeds: [\"a.target.test\\nevil.example\"]\n"},
	}
	for name, c := range cases {
		dir := t.TempDir()
		os.MkdirAll(filepath.Join(dir, "lists"), 0o755)
		os.WriteFile(filepath.Join(dir, "lists", "w.txt"), []byte("www\n"), 0o644)
		body := strings.Replace(sample, c[0], c[1], 1)
		if body == sample {
			t.Fatalf("%s: test pattern %q not found", name, c[0])
		}
		p := filepath.Join(dir, "s.yaml")
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: scenario was accepted", name)
		}
	}
}

func TestOASTFieldsAreChecked(t *testing.T) {
	base := `id: t/oast
track: oast
world:
  zones:
    - name: shop.test
      records:
        - {name: www, type: A, value: 192.0.2.1}
    - name: oast.test
      forward: "@collector"
  resolvers:
    - {name: honest, ip: 10.77.0.2}
  hosts:
    - {name: collector, ip: 10.77.0.9, role: collector, domain: oast.test}
    - {name: app, ip: 10.77.0.20, role: ssrf, path: "/f?url=x", inject: ["param:url"]}
selftest:
  - {url: "http://shop.test/", via: app, status: 200}
`
	dir := t.TempDir()
	p := filepath.Join(dir, "s.yaml")
	os.WriteFile(p, []byte(base), 0o644)
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if hs := s.OriginHosts(); len(hs) != 1 || hs[0].Name != "app" || hs[0].Callback != "http" {
		t.Fatalf("oast truth: %+v", hs)
	}
	if cs := s.CandidateHosts(); len(cs) != 1 {
		t.Fatalf("the collector must not be a target: %+v", cs)
	}
	for name, swap := range map[string][2]string{
		"bad inject":        {`inject: ["param:url"]`, `inject: ["cookie:sid"]`},
		"no inject":         {`, inject: ["param:url"]`, ``},
		"path with quote":   {`path: "/f?url=x"`, `path: "/f?url=x'"`},
		"forward to a host": {`forward: "@collector"`, `forward: "@app"`},
		"collector domain":  {`domain: oast.test`, `domain: "oast test"`},
		"long delay":        {`inject: ["param:url"]}`, `inject: ["param:url"], callback_delay: 1h}`},
		"bad callback":      {`inject: ["param:url"]}`, `inject: ["param:url"], callback: tcp}`},
	} {
		body := strings.Replace(base, swap[0], swap[1], 1)
		if body == base {
			t.Fatalf("%s: pattern not found", name)
		}
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
