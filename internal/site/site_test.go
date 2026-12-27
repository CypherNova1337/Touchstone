package site

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/runner"
	"github.com/CypherNova1337/touchstone/internal/score"
)

func TestWriteEscapesAndSplitsByTrack(t *testing.T) {
	dir := t.TempDir()
	rs := []runner.Result{
		{Tool: "a", ToolVersion: "<script>alert(1)</script>", Scenario: "cors/basic", Track: "cors", Title: "<img src=x onerror=alert(1)>", Run: 1,
			Score: score.Result{TP: 1, Expected: 1, Precision: 1, Recall: 1}, Holdout: "abc123"},
		{Tool: "b", ToolVersion: "2", Scenario: "dns/baseline", Track: "dns", Run: 1, Score: score.Result{TP: 1, Expected: 2, Precision: 1, Recall: 0.5}, Holdout: "abc123"},
	}
	if err := Write(dir, "0.9.0", "https://example.test/repo", rs); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"index.html", "scorecard.json", "tracks/cors.html", "tracks/dns.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	for _, f := range []string{"index.html", "tracks/cors.html"} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		if strings.Contains(string(b), "<script>alert") || strings.Contains(string(b), "<img src=x") {
			t.Errorf("%s: tool text not escaped", f)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "index.html"))
	if !strings.Contains(string(b), "<b>abc123</b><span>holdout key</span>") || strings.Index(string(b), "Subdomain discovery") > strings.Index(string(b), ">CORS<") {
		t.Error("holdout note missing or tracks out of order")
	}
	for _, f := range []string{"badges/a.svg", "badges/a/cors.svg", "badges/b/dns.svg"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	bad := append([]runner.Result{}, rs...)
	bad[0].Tool = "../../x"
	if err := Write(t.TempDir(), "0.9.0", "", bad); err == nil {
		t.Error("a tool name that isn't a plain name must be refused")
	}
	rs[0].Track = "../../etc"
	if err := Write(t.TempDir(), "0.9.0", "", rs); err == nil {
		t.Error("a track that isn't a plain name must be refused")
	}
}
