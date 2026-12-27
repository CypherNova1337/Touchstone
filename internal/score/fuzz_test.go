package score

import (
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/secrets"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

// FuzzParsers feeds arbitrary tool output to every parser and scorer:
// output comes from the tool under test, which may be hostile.
func FuzzParsers(f *testing.F) {
	f.Add("www.target.test\nhttps://10.77.0.5:443/x\n*.a.target.test.\n")
	f.Add(`{"host":"a.target.test","evidence":{"match":"AKIA…MNOP (len 20)"}}` + "\n{bad json\n")
	f.Add("http://dev.shop.test//.git/config\nhttp://[::1]:80/\n%zz\n")
	f.Add("AKIA…MNOP (len 99999999999999999999)\n" + strings.Repeat("x", 5000))
	dns := &scenario.Scenario{Track: "dns", Input: scenario.Input{Domain: "target.test"}, World: scenario.World{Zones: []scenario.Zone{{Name: "target.test", Records: []scenario.Record{{Name: "www", Type: "A", Value: "192.0.2.1"}}}}}}
	web := &scenario.Scenario{Track: "exposure", World: scenario.World{Hosts: []scenario.WebHost{{Name: "dev", IP: "10.77.0.21", Hostname: "dev.shop.test", Expose: []string{"git"}}}}}
	sec := &scenario.Scenario{Track: "secrets", Seed: 1, World: scenario.World{Files: []secrets.File{{Name: "a.js", Kind: "bundle", Size: 500, Secrets: []string{"github-token"}}}}}
	w := zone.New(dns)
	f.Fuzz(func(t *testing.T, out string) {
		for _, format := range []string{"lines", "jsonl"} {
			names := Parse(strings.NewReader(out), format, "host")
			Score(dns, w, names)
			vals := ParseValues(strings.NewReader(out), format, "evidence.match")
			Score(web, nil, vals)
			Score(sec, nil, vals)
		}
	})
}
