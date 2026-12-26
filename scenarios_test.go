package touchstone

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/selftest"
	"github.com/CypherNova1337/touchstone/internal/world"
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
		running, err := world.Start(s, world.Ephemeral)
		if err != nil {
			t.Fatal(err)
		}
		results, ok := selftest.Run(s, running.Addr)
		running.Stop()
		if !ok {
			for _, r := range results {
				if !r.OK {
					t.Errorf("%s: %s", s.ID, r)
				}
			}
		}
		if len(s.World.Hosts) > 0 {
			if len(s.OriginHosts()) == 0 && len(s.Truth.Origins) == 0 {
				t.Errorf("%s: no origin to find", s.ID)
			}
			continue
		}
		real := 0
		for _, n := range zone.New(s).Real() {
			if strings.HasSuffix(n, "."+s.Input.Domain) {
				real++
			}
		}
		if real <= len(s.Input.Seeds) {
			t.Errorf("%s: nothing to find beyond the seeds", s.ID)
		}
	}
}
