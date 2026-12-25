package touchstone

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/dnsd"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/selftest"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

// Every shipped scenario must load, pass its own self-test and expect at least one name.
func TestScenariosSelfTest(t *testing.T) {
	var files []string
	filepath.Walk("scenarios", func(p string, info os.FileInfo, err error) error {
		if err == nil && strings.HasSuffix(p, ".yaml") {
			files = append(files, p)
		}
		return nil
	})
	if len(files) == 0 {
		t.Fatal("no scenarios found")
	}
	ids := map[string]string{}
	for _, f := range files {
		s, err := scenario.Load(f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		if prev, dup := ids[s.ID]; dup {
			t.Errorf("%s: id %q already used by %s", f, s.ID, prev)
		}
		ids[s.ID] = f
		if len(s.Selftest) == 0 {
			t.Errorf("%s: no self-test probes", s.ID)
		}
		w := zone.New(s)
		servers := map[string]*dnsd.Server{}
		for _, r := range s.World.Resolvers {
			srv := dnsd.New(s, r, w)
			if err := srv.Start("127.0.0.1:0"); err != nil {
				t.Fatal(err)
			}
			servers[r.Name] = srv
		}
		results, ok := selftest.Run(s, func(n string) string { return servers[n].Addr() })
		for _, srv := range servers {
			srv.Stop()
		}
		if !ok {
			for _, r := range results {
				if !r.OK {
					t.Errorf("%s: %s", s.ID, r)
				}
			}
		}
		real := 0
		for _, n := range w.Real() {
			if strings.HasSuffix(n, "."+s.Input.Domain) {
				real++
			}
		}
		if real <= len(s.Input.Seeds) {
			t.Errorf("%s: nothing to find beyond the seeds", s.ID)
		}
	}
}
