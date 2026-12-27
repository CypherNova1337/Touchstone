package scenario

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzLoad loads arbitrary scenario files: a scenario can arrive in a pull
// request, so loading one must never panic or hang.
func FuzzLoad(f *testing.F) {
	f.Add([]byte(sample))
	paths, _ := filepath.Glob("../../scenarios/*/*.yaml")
	for i, p := range paths {
		if i%4 == 0 {
			if b, err := os.ReadFile(p); err == nil {
				f.Add(b)
			}
		}
	}
	dir := f.TempDir()
	os.MkdirAll(filepath.Join(dir, "lists"), 0o755)
	os.WriteFile(filepath.Join(dir, "lists", "w.txt"), []byte("www\n{r0}\n"), 0o644)
	p := filepath.Join(dir, "s.yaml")
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 64<<10 {
			return
		}
		os.WriteFile(p, b, 0o644)
		for _, o := range []Options{{}, {SeedOffset: 1000}, {Subnet: "10.201.7.0/24"}} {
			LoadWith(p, o)
		}
	})
}
