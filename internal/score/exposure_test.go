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

func TestScoreContent(t *testing.T) {
	s := &scenario.Scenario{Track: "content", World: scenario.World{Hosts: []scenario.WebHost{
		{Name: "www", IP: "10.77.0.20", Role: "app", Hostname: "www.shop.test", Paths: []string{"/admin/ 401", "/api/", "/robots.txt"}},
		{Name: "app", IP: "10.77.0.21", Role: "app", Hostname: "app.shop.test", CatchAll: "spa"},
	}}}
	got := Score(s, nil, []string{
		"http://www.shop.test/admin [Size: 42] [--> /admin/]",
		"http://www.shop.test/admin/", // the same place
		"http://www.shop.test//api",
		"http://www.shop.test/",
		"http://www.shop.test/nope",
		"http://app.shop.test/admin",
	})
	if got.TP != 2 || got.Neutral != 1 || got.FP != 2 || got.Expected != 3 || got.FN != 1 {
		t.Fatalf("%+v", got)
	}
	if got.Wrong[1].Reason != "catch-all-spa" || got.Wrong[0].Reason != "not-there" {
		t.Fatalf("%+v", got.Wrong)
	}
}

func TestScorePorts(t *testing.T) {
	s := &scenario.Scenario{Track: "services", World: scenario.World{Hosts: []scenario.WebHost{
		{Name: "a", IP: "10.77.0.20", Role: "ports", Ports: []string{"443 ssh", "22 http", "8443 https", "9999 tcp"}},
	}}}
	got := Score(s, nil, []string{"10.77.0.20:443 ssh", "10.77.0.20:22 ssh", "10.77.0.20:8443 ssl|http", "10.77.0.20:9999 tcpwrapped", "10.77.0.20:80 http", "10.77.0.99:22 ssh"})
	if got.TP != 2 || got.Neutral != 1 || got.FP != 3 || got.Expected != 3 {
		t.Fatalf("%+v", got)
	}
	reasons := map[string]bool{}
	for _, w := range got.Wrong {
		reasons[w.Reason] = true
	}
	if !reasons["is-http"] || !reasons["closed"] || !reasons["out-of-scope"] {
		t.Fatalf("%+v", got.Wrong)
	}
	s.Track = "ports"
	if got := Score(s, nil, []string{"10.77.0.20:443", "10.77.0.20 22", "10.77.0.20:8443/tcp"}); got.TP != 2 || got.Expected != 4 {
		t.Fatalf("ports: %+v", got)
	}
}

func TestScoreSQLi(t *testing.T) {
	s := &scenario.Scenario{Track: "sqli", World: scenario.World{Hosts: []scenario.WebHost{
		{Name: "db", IP: "10.77.0.40", Role: "database", Engine: "mariadb"},
		{Name: "shop", IP: "10.77.0.20", Role: "sqli", Hostname: "shop.shop.test", Database: "db", Endpoints: []scenario.Endpoint{
			{Path: "/item", Param: "id", Query: "SELECT a FROM t WHERE id = {}", Extra: []string{"page=1"}},
			{Path: "/safe", Param: "id", Query: "SELECT a FROM t WHERE id = {}", Safe: true},
			{Path: "/name", Param: "n", Query: "SELECT a FROM t WHERE n = '{}'", RejectQuotes: true},
			{Path: "/num", Param: "id", Query: "SELECT a FROM t WHERE id = {}", RejectQuotes: true},
		}},
	}}}
	got := Score(s, nil, []string{
		"http://shop.shop.test/item?id=3&page=1 id",
		"http://shop.shop.test/item?id=3&page=1 page",
		"http://shop.shop.test/safe?id=4",
		"http://shop.shop.test/name?n=x n",
		"http://shop.shop.test/nowhere?x=1 x",
		"http://shop.shop.test/item?id=3&page=1",
	})
	if got.TP != 1 || got.FP != 5 || got.Expected != 2 || got.FN != 1 {
		t.Fatalf("%+v", got)
	}
	want := map[string]bool{"parameter-not-named": true, "parameter-goes-nowhere": true, "parameterized": true, "rejects-quotes": true, "no-such-page": true}
	for _, w := range got.Wrong {
		delete(want, w.Reason)
	}
	if len(want) != 0 {
		t.Fatalf("missing reasons %v in %+v", want, got.Wrong)
	}
}
