package touchstone

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/score"
	"github.com/CypherNova1337/touchstone/internal/secrets"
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
		if s.World.Corpus != nil {
			if _, ok := selftest.Run(s, nil); !ok {
				t.Errorf("%s: corpus contradicts itself", s.ID)
			}
			continue
		}
		if s.FilesOnly() {
			checkFiles(t, s)
			continue
		}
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
		if s.Track == "content" || s.Track == "ports" || s.Track == "services" {
			var all []string
			for _, c := range s.Contents() {
				all = append(all, "http://"+c.Host.Hostname+c.Path)
			}
			for _, p := range s.OpenPorts() {
				all = append(all, fmt.Sprintf("%s:%d %s", p.Host.IP, p.Number, p.Service))
			}
			got := score.Score(s, zone.New(s), all)
			if got.Expected == 0 || got.TP != got.Expected || got.FP != 0 {
				t.Errorf("%s: reporting every answer gives %d of %d with %d wrong", s.ID, got.TP, got.Expected, got.FP)
			}
			continue
		}
		if s.Track == "exposure" || s.Track == "takeover" {
			// Something to find, and the scorer must agree when it's all reported.
			var all []string
			for _, e := range s.Exposures() {
				for p, k := range scenario.ExposurePaths {
					if k == e.Kind {
						all = append(all, "http://"+e.Host.Hostname+p)
					}
				}
			}
			w := zone.New(s)
			for _, n := range s.Input.Targets {
				if ok, _ := score.TakeoverVerdict(s, w, nil, n); ok {
					all = append(all, n)
				}
			}
			got := score.Score(s, w, all)
			if got.Expected == 0 || got.TP != got.Expected {
				t.Errorf("%s: reporting every answer gives %d of %d", s.ID, got.TP, got.Expected)
			}
			continue
		}
		if scenario.AppRoles[s.Track] {
			// At least one real injection and one decoy, and the scorer
			// must count every page right when every page is reported.
			var all []string
			for _, u := range s.EndpointURLs() {
				for _, kv := range strings.Split(strings.SplitN(u, "?", 2)[1], "&") {
					all = append(all, u+" "+strings.SplitN(kv, "=", 2)[0])
				}
			}
			for _, hp := range s.HiddenParams() {
				all = append(all, "http://"+hp.Host.Hostname+hp.Endpoint.Path+" "+hp.Name)
			}
			got := score.Score(s, nil, all)
			if got.Expected == 0 || got.TP != got.Expected || got.FP == 0 {
				t.Errorf("%s: reporting every page gives %d of %d with %d wrong", s.ID, got.TP, got.Expected, got.FP)
			}
			continue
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

// checkFiles makes sure every planted value really is in its file, and
// that there is something to find.
func checkFiles(t *testing.T, s *scenario.Scenario) {
	files, planted := secrets.Generate(s.Seed, s.World.Files)
	again, _ := secrets.Generate(s.Seed, s.World.Files)
	real := 0
	for _, p := range planted {
		body := string(files[p.File])
		// Multi-line values are escaped once or twice depending on the
		// file, so check each line of the value is there.
		for _, line := range strings.Split(p.Value, "\n") {
			if !strings.Contains(body, strings.ReplaceAll(line, "/", `\/`)) && !strings.Contains(body, line) {
				t.Errorf("%s: %s not found in %s", s.ID, p.Kind, p.File)
				break
			}
		}
		if !strings.HasPrefix(p.Kind, "decoy-") {
			real++
		}
	}
	for name := range files {
		if string(files[name]) != string(again[name]) {
			t.Errorf("%s: %s is not the same on every generation", s.ID, name)
		}
	}
	if real == 0 {
		t.Errorf("%s: nothing to find", s.ID)
	}
}
