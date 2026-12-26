package score

import (
	"testing"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

func TestScoreExposure(t *testing.T) {
	s := &scenario.Scenario{Track: "exposure", World: scenario.World{Hosts: []scenario.WebHost{
		{Name: "dev", IP: "10.77.0.21", Role: "app", Hostname: "dev.shop.test", Expose: []string{"git", "env", "env-example"}},
		{Name: "app", IP: "10.77.0.20", Role: "app", Hostname: "app.shop.test", CatchAll: "spa"},
	}}}
	got := Score(s, nil, []string{
		"http://dev.shop.test/.git/config",
		"http://dev.shop.test//.git/HEAD", // same exposure, other path
		"http://dev.shop.test/.env.example",
		"http://app.shop.test/.env",
		"http://other.test/.env",
	})
	if got.TP != 1 || got.Neutral != 1 || got.FP != 2 || got.Expected != 2 || got.FN != 1 {
		t.Fatalf("%+v", got)
	}
	if got.Wrong[0].Reason != "catch-all-spa" || got.Wrong[1].Reason != "out-of-scope" {
		t.Fatalf("reasons: %+v", got.Wrong)
	}
}

func TestScoreTakeover(t *testing.T) {
	s := &scenario.Scenario{Track: "takeover", Input: scenario.Input{Domain: "shop.test",
		Targets: []string{"docs.shop.test", "blog.shop.test", "help.shop.test"}},
		World: scenario.World{
			Zones: []scenario.Zone{
				{Name: "shop.test", Records: []scenario.Record{
					{Name: "docs", Type: "CNAME", Value: "x-docs.github.io."},
					{Name: "blog", Type: "CNAME", Value: "x-blog.github.io."},
					{Name: "help", Type: "A", Value: "10.77.0.20"},
				}},
				{Name: "github.io", Records: []scenario.Record{
					{Name: "x-docs", Type: "A", Value: "10.77.0.30"},
					{Name: "x-blog", Type: "A", Value: "10.77.0.30"},
				}},
			},
			Hosts: []scenario.WebHost{
				{Name: "help", IP: "10.77.0.20", Role: "quote", Service: "github"},
				{Name: "gh", IP: "10.77.0.30", Role: "service", Service: "github", Claimed: []string{"blog.shop.test"}},
			},
		}}
	got := Score(s, zone.New(s), []string{"docs.shop.test", "blog.shop.test", "help.shop.test", "evil.test"})
	if got.TP != 1 || got.FP != 3 || got.Expected != 1 {
		t.Fatalf("%+v", got)
	}
	reasons := map[string]string{}
	for _, w := range got.Wrong {
		reasons[w.Name] = w.Reason
	}
	if reasons["blog.shop.test"] != "claimed" || reasons["help.shop.test"] != "quote" || reasons["evil.test"] != "out-of-scope" {
		t.Fatalf("%v", reasons)
	}
}
