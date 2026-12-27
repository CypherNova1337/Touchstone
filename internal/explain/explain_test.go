package explain

import (
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/runner"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/score"
	"github.com/CypherNova1337/touchstone/internal/trace"
)

func TestDNSVerdicts(t *testing.T) {
	s := &scenario.Scenario{Track: "dns"}
	res := &runner.Result{Tool: "t", Scenario: "dns/x", Score: score.Result{
		Wrong:  []score.Wrong{{Name: "fake.target.test", Reason: "hijacked"}},
		Missed: []string{"never.target.test", "trunc.target.test", "seen.target.test", "lost.target.test"},
	}}
	ev := []trace.Event{
		{Kind: "dns", Server: "honest", Name: "fake.target.test", Type: "A", Code: "NXDOMAIN"},
		{Kind: "dns", Server: "hijack", Name: "fake.target.test", Type: "A", Code: "NOERROR", Note: "hijacked", Answer: "198.51.100.1"},
		{Kind: "dns", Server: "tcponly", Name: "trunc.target.test", Type: "A", Net: "udp", Code: "NOERROR", Note: "truncated"},
		{Kind: "dns", Server: "honest", Name: "seen.target.test", Type: "A", Code: "NOERROR", Answer: "192.0.2.1"},
		{Kind: "dns", Server: "flaky", Name: "lost.target.test", Type: "A", Code: "none", Note: "dropped"},
		{Kind: "dropped", Bytes: 7},
	}
	r := Build(res, s, ev)
	want := map[string]string{
		"fake.target.test":  "honest said it doesn't exist; it believed hijack's made-up address",
		"never.target.test": "never asked about it",
		"trunc.target.test": "every answer came back truncated and it never retried over TCP",
		"seen.target.test":  "got a real answer and still left it out",
		"lost.target.test":  "every attempt failed and it gave up",
	}
	for _, it := range append(r.Wrong, r.Missed...) {
		if want[it.Answer] != it.Verdict {
			t.Errorf("%s: %q", it.Answer, it.Verdict)
		}
	}
	if r.Traffic.DNS != 5 || r.Traffic.Lost != 7 || r.Traffic.Outcomes["dropped"] != 1 {
		t.Errorf("traffic: %+v", r.Traffic)
	}
	if !strings.Contains(r.Text(), "Wrong (1)") {
		t.Error(r.Text())
	}
}

func TestWebVerdicts(t *testing.T) {
	s := &scenario.Scenario{Track: "exposure", World: scenario.World{Hosts: []scenario.WebHost{
		{Name: "app", IP: "10.77.0.20", Hostname: "app.shop.test", CatchAll: "spa", Expose: []string{"env"}},
		{Name: "dev", IP: "10.77.0.21", Hostname: "dev.shop.test", Expose: []string{"git"}},
	}}}
	res := &runner.Result{Score: score.Result{
		Wrong:  []score.Wrong{{Name: "app.shop.test/.git/config", Reason: "catch-all-spa"}},
		Missed: []string{"dev git", "app env"},
	}}
	ev := []trace.Event{
		{Kind: "http", Server: "app", Name: "app.shop.test", Type: "GET", Path: "/.git/config", Code: "200", Bytes: 377},
		{Kind: "http", Server: "dev", Name: "dev.shop.test", Type: "GET", Path: "//.git/config", Code: "200", Bytes: 280},
	}
	r := Build(res, s, ev)
	if r.Wrong[0].Verdict != "took the host's spa catch-all answer for the real thing" {
		t.Error(r.Wrong[0].Verdict)
	}
	if r.Missed[0].Verdict != "fetched it and didn't recognize it" || r.Missed[1].Verdict != "never requested any of its paths" {
		t.Errorf("%+v", r.Missed)
	}
}

func TestLoopAndIPv6Verdicts(t *testing.T) {
	res := &runner.Result{Score: score.Result{
		Wrong:  []score.Wrong{{Name: "loop.target.test", Reason: "no-address"}},
		Missed: []string{"v6.target.test"},
	}}
	ev := []trace.Event{
		{Kind: "dns", Server: "honest", Name: "loop.target.test", Type: "A", Code: "NOERROR", Answer: "CNAME a.target.test,CNAME loop.target.test,CNAME a.target.test"},
		{Kind: "dns", Server: "honest", Name: "v6.target.test", Type: "A", Code: "NOERROR"},
	}
	r := Build(res, &scenario.Scenario{Track: "dns"}, ev)
	if r.Wrong[0].Verdict != "its CNAMEs loop and never reach an address, but it reported it anyway" {
		t.Error(r.Wrong[0].Verdict)
	}
	if r.Missed[0].Verdict != "asked for A and got no data, and never asked for AAAA, where its address is" {
		t.Error(r.Missed[0].Verdict)
	}
}
