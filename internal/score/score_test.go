package score

import (
	"reflect"
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"WWW.Target.Test.":               "www.target.test",
		"https://api.target.test:8443/x": "api.target.test",
		"api.target.test:53":             "api.target.test",
		"*.dev.target.test":              "dev.target.test",
		"  mail.target.test  ":           "mail.target.test",
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseFormats(t *testing.T) {
	lines := "www.target.test. A 192.0.2.1\n# comment\n\napi.target.test [A] [192.0.2.2]\n"
	if got := Parse(strings.NewReader(lines), "lines", ""); !reflect.DeepEqual(got, []string{"www.target.test", "api.target.test"}) {
		t.Errorf("lines: %v", got)
	}
	jl := `{"host":"www.target.test","a":["1.1.1.1"]}` + "\n" + `not json` + "\n" + `{"host":"API.target.test"}`
	if got := Parse(strings.NewReader(jl), "jsonl", "host"); !reflect.DeepEqual(got, []string{"www.target.test", "api.target.test"}) {
		t.Errorf("jsonl: %v", got)
	}
}

func TestScoreClassifies(t *testing.T) {
	s := &scenario.Scenario{
		World: scenario.World{
			Zones: []scenario.Zone{{Name: "target.test", Records: []scenario.Record{
				{Name: "*", Type: "A", Value: "198.51.100.50"},
				{Name: "www", Type: "A", Value: "192.0.2.10"},
				{Name: "api", Type: "A", Value: "192.0.2.11"},
				{Name: "mail", Type: "A", Value: "198.51.100.50"},
				{Name: "x.ent", Type: "A", Value: "192.0.2.20"},
			}}},
			Resolvers: []scenario.Resolver{{Name: "honest", IP: "10.77.0.2"}},
		},
		Input: scenario.Input{Domain: "target.test", Seeds: []string{"www.target.test"}},
		Truth: scenario.Truth{Ignore: []string{"mail"}},
	}
	w := zone.New(s)
	got := Score(s, w, []string{"www.target.test", "api.target.test", "api.target.test", "junk.target.test", "mail.target.test", "evil.example", "ent.target.test"})
	if got.Expected != 2 || got.TP != 1 || got.FP != 3 || got.Neutral != 2 || got.FN != 1 {
		t.Fatalf("unexpected score: %+v", got)
	}
	reasons := map[string]string{}
	for _, w := range got.Wrong {
		reasons[w.Name] = w.Reason
	}
	if reasons["junk.target.test"] != "wildcard" || reasons["evil.example"] != "out-of-scope" || reasons["ent.target.test"] != "no-address" {
		t.Fatalf("reasons: %v", reasons)
	}
	if got.Precision != 1.0/4 || got.Recall != 0.5 {
		t.Fatalf("precision %.2f recall %.2f", got.Precision, got.Recall)
	}
}

func TestScoreOriginsByDecoyKind(t *testing.T) {
	s := &scenario.Scenario{
		Input: scenario.Input{Domain: "www.target.test"},
		World: scenario.World{Hosts: []scenario.WebHost{
			{Name: "edge", IP: "10.0.0.10", Role: "front"},
			{Name: "origin", IP: "10.0.0.51", Role: "origin"},
			{Name: "shop", IP: "10.0.0.52", Role: "lookalike"},
			{Name: "lb", IP: "10.0.0.53", Role: "default", Cert: []string{"*.target.test"}},
			{Name: "slow", IP: "10.0.0.54", Role: "default", Delay: "20s"},
			{Name: "origin2", IP: "10.0.0.55", Role: "origin"},
		}},
	}
	got := Score(s, nil, []string{"10.0.0.51", "10.0.0.52", "10.0.0.53", "10.0.0.54", "10.0.0.10", "192.0.2.9", "www.target.test"})
	if got.Expected != 2 || got.TP != 1 || got.FN != 1 || got.FP != 5 || got.Neutral != 1 {
		t.Fatalf("%+v", got)
	}
	reasons := map[string]string{}
	for _, w := range got.Wrong {
		reasons[w.Name] = w.Reason
	}
	want := map[string]string{"10.0.0.52": "lookalike", "10.0.0.53": "shared-cert", "10.0.0.54": "tarpit", "10.0.0.10": "front", "192.0.2.9": "out-of-scope"}
	for ip, r := range want {
		if reasons[ip] != r {
			t.Errorf("%s: got %q want %q", ip, reasons[ip], r)
		}
	}
	for _, n := range got.Names {
		if strings.HasPrefix(n, "10.0.0.") {
			t.Fatalf("known hosts should be recorded by name, got %q", n)
		}
	}
}
