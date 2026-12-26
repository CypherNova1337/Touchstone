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
