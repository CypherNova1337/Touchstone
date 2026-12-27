package schema

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/adapter"
	"github.com/CypherNova1337/touchstone/internal/corpus"
	"github.com/CypherNova1337/touchstone/internal/report"
	"github.com/CypherNova1337/touchstone/internal/runner"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/secrets"
	"github.com/CypherNova1337/touchstone/internal/site"
)

var update = flag.Bool("update", false, "rewrite docs/schema from the code")

const base = "https://cyphernova1337.github.io/Touchstone/schema/"

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func schemas() map[string]map[string]any {
	root := "../.."
	docs := Comments(filepath.Join(root, "internal/scenario"), filepath.Join(root, "internal/secrets"),
		filepath.Join(root, "internal/corpus"), filepath.Join(root, "internal/adapter"), filepath.Join(root, "internal/runner"),
		filepath.Join(root, "internal/report"), filepath.Join(root, "internal/score"), filepath.Join(root, "internal/dnsd"),
		filepath.Join(root, "internal/webd"), filepath.Join(root, "internal/oastd"))
	var tracks []string
	for _, t := range site.Tracks {
		tracks = append(tracks, t.ID)
	}
	docs["Scenario.Track"] = "Which kind of tool the world tests: " + strings.Join(tracks, ", ") + "."
	enums := scenario.Vocabulary()
	enums["File.Kind"] = []string{"bundle", "config", "env", "sourcemap"}
	enums["File.Secrets"] = keys(secrets.SecretKinds)
	enums["File.Decoys"] = keys(secrets.DecoyKinds)
	enums["Spec.Category"] = corpus.Categories()
	enums["Output.Format"] = []string{"jsonl", "lines"}
	return map[string]map[string]any{
		"scenario-1.json": Generate(reflect.TypeOf(scenario.Scenario{}), Options{ID: base + "scenario-1.json", Title: "Touchstone scenario, format 1",
			Description: "A world with a known answer key. See docs/scenarios.md.", Tag: "yaml", Strict: true, Docs: docs, Enums: enums}),
		"adapter-1.json": Generate(reflect.TypeOf(adapter.Adapter{}), Options{ID: base + "adapter-1.json", Title: "Touchstone adapter, format 1",
			Description: "How to run one tool and read its answers. See docs/adapters.md.", Tag: "yaml", Strict: true, Docs: docs, Enums: enums}),
		"result-1.json": Generate(reflect.TypeOf(runner.Result{}), Options{ID: base + "result-1.json", Title: "Touchstone result.json, format 1",
			Description: "One tool on one world, one run. Later versions may add fields.", Tag: "json", Docs: docs, Enums: enums}),
		"scorecard-1.json": Generate(reflect.TypeOf(report.Card{}), Options{ID: base + "scorecard-1.json", Title: "Touchstone scorecard.json, format 1",
			Description: "Totals per tool and per world. Later versions may add fields.", Tag: "json", Docs: docs, Enums: enums}),
	}
}

func TestSchemasMatchTheCode(t *testing.T) {
	for name, s := range schemas() {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		enc.Encode(s)
		path := filepath.Join("../../docs/schema", name)
		if *update {
			if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		have, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(have, b.Bytes()) {
			t.Errorf("%s is out of date: run go test ./internal/schema -update", path)
		}
	}
}

// Every shipped scenario and adapter must pass its own schema's structure:
// the keys it uses all exist in the schema.
func TestShippedFilesUseOnlyKnownKeys(t *testing.T) {
	s := schemas()
	check := func(glob, schemaName string) {
		files, _ := filepath.Glob(glob)
		if len(files) == 0 {
			t.Fatalf("no files for %s", glob)
		}
		props := s[schemaName]["properties"].(map[string]any)
		for _, f := range files {
			raw, _ := os.ReadFile(f)
			for _, line := range strings.Split(string(raw), "\n") {
				if line == "" || line[0] == ' ' || line[0] == '#' || !strings.Contains(line, ":") {
					continue
				}
				k := strings.TrimSpace(strings.SplitN(line, ":", 2)[0])
				if _, ok := props[k]; !ok {
					t.Errorf("%s: top-level key %q isn't in %s", f, k, schemaName)
				}
			}
		}
	}
	check("../../scenarios/*/*.yaml", "scenario-1.json")
	check("../../adapters/*.yaml", "adapter-1.json")
}
