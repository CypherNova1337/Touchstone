package report

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/runner"
)

// Load collects every result.json under dir.
func Load(dir string) ([]runner.Result, error) {
	var out []runner.Result
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "result.json" {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var r runner.Result
		if err := json.Unmarshal(b, &r); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, r)
		return nil
	})
	return out, err
}

type totals struct {
	tool                string
	version             string
	reviewed            bool
	tp, fp, fn, expect  int
	silent, errors, run int
	queries             int
	seconds             float64
}

func pct(n, d int) string {
	if d == 0 {
		return "–"
	}
	return fmt.Sprintf("%.0f%%", 100*float64(n)/float64(d))
}

// Markdown renders a scorecard. Precision and recall are summed over every
// scenario (micro-averaged), so big scenarios count for more than small ones.
func Markdown(results []runner.Result) string {
	byTool := map[string]*totals{}
	var tools []string
	scen := map[string][]runner.Result{}
	var ids []string
	for _, r := range results {
		t := byTool[r.Tool]
		if t == nil {
			t = &totals{tool: r.Tool, version: r.ToolVersion, reviewed: r.Reviewed}
			byTool[r.Tool] = t
			tools = append(tools, r.Tool)
		}
		t.run++
		t.tp += r.Score.TP
		t.fp += r.Score.FP
		t.fn += r.Score.FN
		t.expect += r.Score.Expected
		t.queries += r.Queries
		t.seconds += r.Seconds
		if r.Silent != "" {
			t.silent++
		}
		if r.Error != "" {
			t.errors++
		}
		if _, ok := scen[r.Scenario]; !ok {
			ids = append(ids, r.Scenario)
		}
		scen[r.Scenario] = append(scen[r.Scenario], r)
	}
	sort.Strings(ids)
	sort.Slice(tools, func(i, j int) bool {
		a, b := byTool[tools[i]], byTool[tools[j]]
		fa, fb := f1(a), f1(b)
		if fa != fb {
			return fa > fb
		}
		return a.tool < b.tool
	})

	var b strings.Builder
	b.WriteString("# Touchstone scorecard\n\n")
	b.WriteString("| Tool | Version | Precision | Recall | False positives | Silent failures | Queries per find | Time |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")
	for _, name := range tools {
		t := byTool[name]
		qpf := "–"
		if t.tp > 0 {
			qpf = fmt.Sprintf("%.0f", float64(t.queries)/float64(t.tp))
		}
		ver := t.version
		if !t.reviewed {
			ver += " ¹"
		}
		silent := fmt.Sprintf("%d / %d", t.silent, t.run)
		if t.errors > 0 {
			silent += fmt.Sprintf(" (%d errors)", t.errors)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d | %s | %s | %.1fs |\n",
			t.tool, ver, pct(t.tp, t.tp+t.fp), pct(t.tp, t.expect), t.fp, silent, qpf, t.seconds)
	}
	b.WriteString("\n¹ Adapter not yet reviewed by the tool's maintainer.\n")

	for _, id := range ids {
		rs := scen[id]
		sort.Slice(rs, func(i, j int) bool { return rs[i].Tool < rs[j].Tool })
		fmt.Fprintf(&b, "\n## %s\n\n", id)
		if rs[0].Title != "" {
			b.WriteString(rs[0].Title + "\n\n")
		}
		b.WriteString("| Tool | Found | Precision | Recall | Wrong | Notes |\n|---|---|---|---|---|---|\n")
		for _, r := range rs {
			notes := []string{}
			if r.Error != "" {
				notes = append(notes, "error: "+firstLine(r.Error))
			}
			if r.Silent != "" {
				notes = append(notes, "**silent failure: "+r.Silent+"**")
			}
			if r.TimedOut {
				notes = append(notes, "timed out")
			}
			if r.ExitCode != 0 && r.Error == "" {
				notes = append(notes, fmt.Sprintf("exit %d", r.ExitCode))
			}
			fmt.Fprintf(&b, "| %s | %d of %d | %s | %s | %s | %s |\n", r.Tool, r.Score.TP, r.Score.Expected,
				pct(r.Score.TP, r.Score.TP+r.Score.FP), pct(r.Score.TP, r.Score.Expected),
				wrongSummary(r), strings.Join(notes, "; "))
		}
	}
	return b.String()
}

func f1(t *totals) float64 {
	if t.tp == 0 {
		return 0
	}
	p := float64(t.tp) / float64(t.tp+t.fp)
	r := float64(t.tp) / float64(t.expect)
	return 2 * p * r / (p + r)
}

func wrongSummary(r runner.Result) string {
	if len(r.Score.Wrong) == 0 {
		return "0"
	}
	counts := map[string]int{}
	for _, w := range r.Score.Wrong {
		counts[w.Reason]++
	}
	var parts []string
	for reason, n := range counts {
		parts = append(parts, fmt.Sprintf("%d %s", n, reason))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
