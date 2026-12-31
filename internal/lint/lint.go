// Package lint checks scenario and adapter files before they're used:
// everything the loaders refuse, and the things they accept that still
// make a poor world or adapter.
package lint

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/CypherNova1337/touchstone/internal/adapter"
	"github.com/CypherNova1337/touchstone/internal/corpus"
	"github.com/CypherNova1337/touchstone/internal/runner"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/score"
	"github.com/CypherNova1337/touchstone/internal/secrets"
	"github.com/CypherNova1337/touchstone/internal/site"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

// Issue is one problem in one file.
type Issue struct {
	Path  string
	Error bool // false for a warning
	Msg   string
}

func (i Issue) String() string {
	level := "warning"
	if i.Error {
		level = "error"
	}
	return fmt.Sprintf("%s: %s: %s", i.Path, level, i.Msg)
}

// Files lints every .yaml file under paths.
func Files(paths []string) []Issue {
	var files []string
	for _, p := range paths {
		filepath.WalkDir(p, func(f string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && (strings.HasSuffix(f, ".yaml") || strings.HasSuffix(f, ".yml")) {
				files = append(files, f)
			}
			return nil
		})
	}
	var out []Issue
	ids := map[string]string{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			out = append(out, Issue{f, true, err.Error()})
			continue
		}
		var top map[string]any
		yaml.Unmarshal(raw, &top)
		if _, isAdapter := top["run"]; isAdapter {
			out = append(out, Adapter(f, top)...)
			continue
		}
		issues, id := Scenario(f, top)
		out = append(out, issues...)
		if id != "" {
			if prev, dup := ids[id]; dup {
				out = append(out, Issue{f, true, fmt.Sprintf("id %q is already used by %s", id, prev)})
			}
			ids[id] = f
		}
	}
	return out
}

func knownTrack(t string) bool {
	for _, k := range site.Tracks {
		if k.ID == t {
			return true
		}
	}
	return false
}

// Scenario lints one scenario file, and returns its ID.
func Scenario(path string, top map[string]any) ([]Issue, string) {
	var out []Issue
	warn := func(format string, a ...any) { out = append(out, Issue{path, false, fmt.Sprintf(format, a...)}) }
	s, err := scenario.Load(path)
	if err != nil {
		msg := strings.TrimPrefix(err.Error(), path+": ")
		return []Issue{{path, true, msg}}, ""
	}
	if _, ok := top["format"]; !ok {
		warn("add \"format: %d\" so the file keeps meaning the same thing in later versions", scenario.Format)
	}
	if !strings.HasPrefix(s.ID, s.Track+"/") {
		warn("id %q doesn't start with its track, %q", s.ID, s.Track+"/")
	}
	if dir := filepath.Base(filepath.Dir(path)); dir != s.Track {
		warn("the file is in %s/ but its track is %q", dir, s.Track)
	}
	if !knownTrack(s.Track) {
		warn("track %q isn't one Touchstone knows; it will be scored like an origin world", s.Track)
	}
	if strings.TrimSpace(s.Title) == "" {
		warn("no title: scorecards show it next to every result")
	}
	if strings.TrimSpace(s.Description) == "" {
		warn("no description of what the world throws at a tool")
	}
	if !s.FilesOnly() && len(s.Selftest) == 0 {
		warn("no self-test probes: a broken world would be scored as if it worked")
	}
	if n := answers(s); n == 0 {
		out = append(out, Issue{path, true, "there is nothing for a tool to find"})
	}
	w := zone.New(s)
	for _, h := range s.World.Hosts {
		if h.Hostname == "" {
			continue
		}
		found := false
		for _, a := range w.Addresses(scenario.Canon(h.Hostname)) {
			found = found || a == h.IP
		}
		if !found {
			warn("host %s: hostname %s doesn't resolve to it; add a record with value \"@%s\"", h.Name, h.Hostname, h.Name)
		}
	}
	for _, t := range s.Input.Targets {
		if len(w.Addresses(t)) == 0 {
			warn("target %s doesn't resolve to anything", t)
		}
	}
	return out, s.ID
}

// answers counts what a tool could find in s.
func answers(s *scenario.Scenario) int {
	switch {
	case s.World.Corpus != nil:
		n := 0
		for _, c := range corpus.Build(s.Seed, *s.World.Corpus) {
			if c.Match {
				n++
			}
		}
		return n
	case len(s.World.Files) > 0:
		_, planted := secrets.Generate(s.Seed, s.World.Files)
		n := 0
		for _, p := range planted {
			if !strings.HasPrefix(p.Kind, "decoy-") {
				n++
			}
		}
		return n
	case s.Track == "content":
		return len(s.Contents())
	case s.Track == "params":
		return len(s.HiddenParams())
	case scenario.AppRoles[s.Track]:
		return len(s.Injections())
	case s.Track == "ports" || s.Track == "services":
		return len(s.OpenPorts())
	case s.Track == "exposure":
		n := 0
		for _, e := range s.Exposures() {
			if !e.Neutral {
				n++
			}
		}
		return n
	case s.Track == "takeover":
		w, n := zone.New(s), 0
		for _, t := range s.Input.Targets {
			if ok, _ := score.TakeoverVerdict(s, w, nil, t); ok {
				n++
			}
		}
		return n
	case len(s.World.Hosts) > 0:
		return len(s.OriginHosts())
	}
	n := 0
	for _, name := range zone.New(s).Real() {
		if strings.HasSuffix(name, "."+s.Input.Domain) {
			n++
		}
	}
	return n
}

// Adapter lints one adapter file.
func Adapter(path string, top map[string]any) []Issue {
	var out []Issue
	warn := func(format string, a ...any) { out = append(out, Issue{path, false, fmt.Sprintf(format, a...)}) }
	a, err := adapter.Load(path)
	if err != nil {
		return []Issue{{path, true, strings.TrimPrefix(err.Error(), path+": ")}}
	}
	if _, ok := top["format"]; !ok {
		warn("add \"format: %d\" so the file keeps meaning the same thing in later versions", adapter.Format)
	}
	vars := map[string]string{}
	for _, p := range runner.Placeholders() {
		vars[p] = "x"
	}
	if _, err := a.Expand(vars); err != nil {
		out = append(out, Issue{path, true, strings.TrimPrefix(err.Error(), a.Name+": ")})
	}
	if a.Version == "" {
		warn("no version: scorecards can't say which build was measured")
	}
	if a.Homepage == "" {
		warn("no homepage")
	}
	if len(a.Tracks) == 0 {
		warn("no tracks: the adapter will be run against every world")
	}
	for _, t := range a.Tracks {
		if !knownTrack(t) {
			warn("track %q isn't one Touchstone knows", t)
		}
	}
	if a.Timeout == "" {
		warn("no timeout: runs default to 10m")
	}
	return out
}
