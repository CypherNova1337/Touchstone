package report

import (
	"math"
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/runner"
	"github.com/CypherNova1337/touchstone/internal/score"
)

func result(tool, scen string, run int, seed int64, tp, fp, expected int, names ...string) runner.Result {
	return runner.Result{Tool: tool, Scenario: scen, Run: run, Seed: seed,
		Score: score.Result{TP: tp, FP: fp, Expected: expected, Names: names}}
}

func TestBuildMicroAveragesAndStability(t *testing.T) {
	card := Build([]runner.Result{
		result("a", "s1", 1, 1, 9, 1, 10, "x", "y"),
		result("a", "s1", 2, 1, 9, 1, 10, "x", "z"),
		result("a", "s2", 1, 1, 1, 0, 2, "q"),
		result("b", "s1", 1, 1, 0, 0, 10),
	})
	if len(card.Tools) != 2 || card.Tools[0].Tool != "a" {
		t.Fatalf("tools: %+v", card.Tools)
	}
	a := card.Tools[0]
	if a.TP != 19 || a.Expected != 22 || math.Abs(a.Precision-19.0/21) > 1e-9 {
		t.Fatalf("micro average wrong: %+v", a)
	}
	if !math.IsNaN(card.Tools[1].Precision) {
		t.Fatal("no reports means precision is undefined, not 0")
	}
	row := card.Scenarios[0].Rows[0]
	if row.Runs != 2 || math.Abs(row.Stability-1.0/3) > 1e-9 {
		t.Fatalf("stability %.3f over %d runs", row.Stability, row.Runs)
	}
	md := Markdown(card)
	if !strings.Contains(md, "stability 0.33") || !strings.Contains(md, "| b |") {
		t.Fatalf("markdown:\n%s", md)
	}
	if !strings.Contains(HTML(card), "<td><b>a</b></td>") {
		t.Fatal("html missing tool row")
	}
	if _, err := JSON(card); err != nil {
		t.Fatal(err)
	}
}

func TestDiffFindsRegressions(t *testing.T) {
	old := Build([]runner.Result{result("a", "s", 1, 1, 9, 0, 10), result("a", "t", 1, 1, 5, 2, 5)})
	cur := Build([]runner.Result{result("a", "s", 1, 1, 6, 3, 10), result("a", "t", 1, 1, 5, 0, 5), result("a", "u", 1, 1, 1, 0, 1)})
	got := map[string]Change{}
	for _, c := range Diff(old, cur, 0.05) {
		got[c.Scenario] = c
	}
	if !got["s"].Regression || !strings.Contains(got["s"].What, "recall 90% → 60%") {
		t.Fatalf("s: %+v", got["s"])
	}
	if got["t"].Regression || !strings.Contains(got["t"].What, "wrong per run 2.0 → 0.0") {
		t.Fatalf("t: %+v", got["t"])
	}
	if got["u"].What != "new" {
		t.Fatalf("u: %+v", got["u"])
	}
}
