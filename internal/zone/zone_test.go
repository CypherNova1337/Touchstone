package zone

import (
	"testing"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

func world(records ...scenario.Record) *World {
	s := &scenario.Scenario{World: scenario.World{Zones: []scenario.Zone{{Name: "t.test", Records: records}}}}
	return New(s)
}

func a(name, ip string) scenario.Record { return scenario.Record{Name: name, Type: "A", Value: ip} }

func TestWildcardFollowsClosestEncloser(t *testing.T) {
	w := world(
		a("*", "1.1.1.1"),
		a("*.dev", "2.2.2.2"),
		a("api.dev", "3.3.3.3"),
		a("x.y.deep", "4.4.4.4"),
	)
	cases := []struct {
		name string
		want string
		real bool
	}{
		{"anything.t.test", "1.1.1.1", false},
		{"a.b.t.test", "1.1.1.1", false},
		{"zz.dev.t.test", "2.2.2.2", false},
		{"a.b.dev.t.test", "2.2.2.2", false},
		{"api.dev.t.test", "3.3.3.3", true},
		{"dev.t.test", "", false},      // exists only as a parent: no data, and no wildcard
		{"y.deep.t.test", "", false},   // same, two levels down
		{"q.y.deep.t.test", "", false}, // closest encloser y.deep has no wildcard
	}
	for _, c := range cases {
		got := w.Addresses(c.name)
		if (c.want == "" && len(got) != 0) || (c.want != "" && (len(got) != 1 || got[0] != c.want)) {
			t.Errorf("%s: got %v, want %q", c.name, got, c.want)
		}
		if w.IsReal(c.name) != c.real {
			t.Errorf("%s: IsReal = %v, want %v", c.name, !c.real, c.real)
		}
	}
	if ans := w.Resolve("q.y.deep.t.test", "A"); ans.Rcode != NXDomain {
		t.Errorf("q.y.deep should be NXDOMAIN, got %v", ans)
	}
	if ans := w.Resolve("dev.t.test", "A"); ans.Rcode != NoError {
		t.Errorf("dev is an empty non-terminal and should be NOERROR/NODATA, got %v", ans)
	}
}

func TestCnameChainsAndDangling(t *testing.T) {
	w := world(
		scenario.Record{Name: "www", Type: "CNAME", Value: "edge"},
		scenario.Record{Name: "edge", Type: "CNAME", Value: "pop.cdn"},
		a("pop.cdn", "5.5.5.5"),
		scenario.Record{Name: "gone", Type: "CNAME", Value: "nowhere.example."},
		scenario.Record{Name: "loop", Type: "CNAME", Value: "loop"},
	)
	if got := w.Addresses("www.t.test"); len(got) != 1 || got[0] != "5.5.5.5" {
		t.Fatalf("www: %v", got)
	}
	if ans := w.Resolve("gone.t.test", "A"); ans.Rcode != NXDomain || len(ans.Records) != 1 {
		t.Fatalf("dangling CNAME should answer the CNAME with NXDOMAIN, got %+v", ans)
	}
	if w.IsReal("gone.t.test") || w.IsReal("loop.t.test") {
		t.Fatal("names that never reach an address are not real")
	}
	real := w.Real()
	if len(real) != 3 {
		t.Fatalf("Real() = %v", real)
	}
}

func TestOutOfZoneIsNXDomain(t *testing.T) {
	w := world(a("www", "1.2.3.4"))
	if ans := w.Resolve("www.other.test", "A"); ans.Rcode != NXDomain {
		t.Fatalf("got %+v", ans)
	}
}
