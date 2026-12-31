package report

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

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
		if r.Format > runner.ResultFormat {
			return fmt.Errorf("%s: written by a newer Touchstone (result format %d); upgrade to read it", p, r.Format)
		}
		r.Dir = filepath.Dir(p)
		out = append(out, r)
		return nil
	})
	return out, err
}

// CardFormat is the version of scorecard.json this Touchstone writes.
const CardFormat = 1

type Card struct {
	Format    int         `json:"format"` // scorecard.json version
	Generated time.Time   `json:"generated"`
	Runs      int         `json:"runs_per_pair"`
	Holdout   string      `json:"holdout_key,omitempty"` // fingerprint of the key every run's seed came from
	Tools     []ToolTotal `json:"tools"`
	Scenarios []Scenario  `json:"scenarios"`
}

type ToolTotal struct {
	Tool      string  `json:"tool"`
	Version   string  `json:"version"`
	Reviewed  bool    `json:"maintainer_reviewed"`
	Runs      int     `json:"runs"`
	TP        int     `json:"true_positives"`
	FP        int     `json:"false_positives"`
	Expected  int     `json:"expected"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
	Silent    int     `json:"silent_failures"`
	Errors    int     `json:"errors"`
	Queries   int     `json:"queries"`
	OffTarget int     `json:"off_target_queries"`
	Seconds   float64 `json:"seconds"`
}

type Scenario struct {
	ID    string `json:"id"`
	Track string `json:"track"`
	Title string `json:"title"`
	Rows  []Row  `json:"rows"`
}

// Row is one tool on one scenario, summed over its runs.
type Row struct {
	Tool      string         `json:"tool"`
	Runs      int            `json:"runs"`
	TP        int            `json:"true_positives"`
	FP        int            `json:"false_positives"`
	Expected  int            `json:"expected"`
	Precision float64        `json:"precision"`
	Recall    float64        `json:"recall"`
	RecallMin float64        `json:"recall_min"`
	RecallMax float64        `json:"recall_max"`
	Stability float64        `json:"stability"` // mean Jaccard of reported names between runs with the same seed; 1 if not measurable
	Wrong     map[string]int `json:"wrong_by_reason"`
	Silent    int            `json:"silent_failures"`
	Errors    []string       `json:"errors,omitempty"`
	TimedOut  int            `json:"timed_out"`
	NonZero   int            `json:"nonzero_exits"`
	Queries   int            `json:"queries"`
	OffTarget int            `json:"off_target_queries"`
	Seconds   float64        `json:"seconds"`
}

func ratio(n, d int) float64 {
	if d == 0 {
		return math.NaN()
	}
	return float64(n) / float64(d)
}

func f1(p, r float64) float64 {
	if math.IsNaN(p) || math.IsNaN(r) || p+r == 0 {
		return 0
	}
	return 2 * p * r / (p + r)
}

// Build aggregates results. Precision and recall are micro-averaged:
// summed over every run before dividing, so bigger worlds weigh more.
func Build(results []runner.Result) Card {
	card := Card{Format: CardFormat, Generated: time.Now().UTC()}
	for i, r := range results {
		if i == 0 {
			card.Holdout = r.Holdout
		} else if r.Holdout != card.Holdout {
			card.Holdout = "mixed"
		}
	}
	tools := map[string]*ToolTotal{}
	type key struct{ tool, scen string }
	groups := map[key][]runner.Result{}
	meta := map[string]Scenario{}
	for _, r := range results {
		t := tools[r.Tool]
		if t == nil {
			t = &ToolTotal{Tool: r.Tool, Version: r.ToolVersion, Reviewed: r.Reviewed}
			tools[r.Tool] = t
		}
		t.Runs++
		t.TP += r.Score.TP
		t.FP += r.Score.FP
		t.Expected += r.Score.Expected
		t.Queries += r.Queries
		t.OffTarget += r.OffTarget
		t.Seconds += r.Seconds
		if r.Silent != "" {
			t.Silent++
		}
		if r.Error != "" {
			t.Errors++
		}
		groups[key{r.Tool, r.Scenario}] = append(groups[key{r.Tool, r.Scenario}], r)
		if _, ok := meta[r.Scenario]; !ok {
			meta[r.Scenario] = Scenario{ID: r.Scenario, Track: r.Track, Title: r.Title}
		}
	}
	for _, t := range tools {
		t.Precision = ratio(t.TP, t.TP+t.FP)
		t.Recall = ratio(t.TP, t.Expected)
		t.F1 = f1(t.Precision, t.Recall)
		card.Tools = append(card.Tools, *t)
	}
	sort.Slice(card.Tools, func(i, j int) bool {
		a, b := card.Tools[i], card.Tools[j]
		if a.F1 != b.F1 {
			return a.F1 > b.F1
		}
		return a.Tool < b.Tool
	})

	for k, rs := range groups {
		row := Row{Tool: k.tool, Runs: len(rs), Wrong: map[string]int{}, RecallMin: 1}
		for _, r := range rs {
			row.TP += r.Score.TP
			row.FP += r.Score.FP
			row.Expected += r.Score.Expected
			row.Queries += r.Queries
			row.OffTarget += r.OffTarget
			row.Seconds += r.Seconds
			for _, w := range r.Score.Wrong {
				row.Wrong[w.Reason]++
			}
			if r.Silent != "" {
				row.Silent++
			}
			if r.Error != "" {
				row.Errors = append(row.Errors, firstLine(r.Error))
			}
			if r.TimedOut {
				row.TimedOut++
			}
			if r.ExitCode != 0 && r.Error == "" {
				row.NonZero++
			}
			rec := ratio(r.Score.TP, r.Score.Expected)
			if !math.IsNaN(rec) {
				row.RecallMin = math.Min(row.RecallMin, rec)
				row.RecallMax = math.Max(row.RecallMax, rec)
			}
		}
		row.Precision = ratio(row.TP, row.TP+row.FP)
		row.Recall = ratio(row.TP, row.Expected)
		row.Stability = stability(rs)
		if card.Runs < len(rs) {
			card.Runs = len(rs)
		}
		sc := meta[k.scen]
		sc.Rows = append(sc.Rows, row)
		meta[k.scen] = sc
	}
	for _, sc := range meta {
		sort.Slice(sc.Rows, func(i, j int) bool { return sc.Rows[i].Tool < sc.Rows[j].Tool })
		card.Scenarios = append(card.Scenarios, sc)
	}
	sort.Slice(card.Scenarios, func(i, j int) bool { return card.Scenarios[i].ID < card.Scenarios[j].ID })
	return card
}

// stability is the mean Jaccard similarity of reported names between pairs
// of runs that used the same seed. A deterministic tool on a deterministic
// world scores 1; flaky resolvers and random probing pull it down.
func stability(rs []runner.Result) float64 {
	sum, n := 0.0, 0
	for i := 0; i < len(rs); i++ {
		for j := i + 1; j < len(rs); j++ {
			if rs[i].Seed != rs[j].Seed {
				continue
			}
			sum += jaccard(rs[i].Score.Names, rs[j].Score.Names)
			n++
		}
	}
	if n == 0 {
		return 1
	}
	return sum / float64(n)
}

func jaccard(a, b []string) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1
	}
	set := map[string]int{}
	for _, x := range a {
		set[x] |= 1
	}
	for _, x := range b {
		set[x] |= 2
	}
	both := 0
	for _, v := range set {
		if v == 3 {
			both++
		}
	}
	return float64(both) / float64(len(set))
}

func pct(v float64) string {
	if math.IsNaN(v) {
		return "-"
	}
	return fmt.Sprintf("%.0f%%", 100*v)
}

func (r Row) recallText() string {
	if r.Runs > 1 && r.RecallMax-r.RecallMin > 0.005 {
		return fmt.Sprintf("%s (%s-%s)", pct(r.Recall), pct(r.RecallMin), pct(r.RecallMax))
	}
	return pct(r.Recall)
}

func (r Row) wrongText() string {
	if len(r.Wrong) == 0 {
		return "0"
	}
	var parts []string
	for reason, n := range r.Wrong {
		parts = append(parts, fmt.Sprintf("%d %s", n, reason))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

func (r Row) notes() []string {
	var n []string
	if r.Silent > 0 {
		n = append(n, fmt.Sprintf("silent failure in %d of %d runs", r.Silent, r.Runs))
	}
	if len(r.Errors) > 0 {
		n = append(n, "error: "+r.Errors[0])
	}
	if r.TimedOut > 0 {
		n = append(n, fmt.Sprintf("timed out %d×", r.TimedOut))
	}
	if r.NonZero > 0 {
		n = append(n, fmt.Sprintf("non-zero exit %d×", r.NonZero))
	}
	if r.Runs > 1 && r.Stability < 0.999 {
		n = append(n, fmt.Sprintf("stability %.2f", r.Stability))
	}
	return n
}

// md makes text safe inside a Markdown table cell: scenario titles and
// versions can come from anyone's pull request and end up in CI summaries.
func md(s string) string {
	r := strings.NewReplacer("|", "\\|", "\n", " ", "\r", " ", "<", "&lt;", ">", "&gt;", "[", "\\[", "]", "\\]", "`", "'")
	return r.Replace(s)
}

func Markdown(c Card) string {
	var b strings.Builder
	b.WriteString("# Touchstone scorecard\n\n")
	if note := holdoutNote(c.Holdout); note != "" {
		b.WriteString(note + "\n\n")
	}
	if c.Runs > 1 {
		fmt.Fprintf(&b, "Up to %d runs per tool and scenario. Recall ranges show the worst and best run.\n\n", c.Runs)
	}
	b.WriteString("| Tool | Version | Precision | Recall | F1 | False positives | Silent failures | Queries per find | Off-target queries | Time |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|\n")
	for _, t := range c.Tools {
		ver := t.Version
		if !t.Reviewed {
			ver += " ¹"
		}
		qpf := "-"
		if t.TP > 0 {
			qpf = fmt.Sprintf("%.0f", float64(t.Queries)/float64(t.TP))
		}
		silent := fmt.Sprintf("%d / %d", t.Silent, t.Runs)
		if t.Errors > 0 {
			silent += fmt.Sprintf(" (%d errors)", t.Errors)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %.2f | %d | %s | %s | %d | %.1fs |\n",
			md(t.Tool), md(ver), pct(t.Precision), pct(t.Recall), t.F1, t.FP, silent, qpf, t.OffTarget, t.Seconds)
	}
	b.WriteString("\n¹ Adapter not yet reviewed by the tool's maintainer.\n")
	for _, sc := range c.Scenarios {
		fmt.Fprintf(&b, "\n## %s\n\n", md(sc.ID))
		if sc.Title != "" {
			b.WriteString(md(sc.Title) + "\n\n")
		}
		b.WriteString("| Tool | Found | Precision | Recall | Wrong | Notes |\n|---|---|---|---|---|---|\n")
		for _, r := range sc.Rows {
			notes := r.notes()
			for i, n := range notes {
				if strings.HasPrefix(n, "silent") {
					notes[i] = "**" + n + "**"
				}
			}
			for i := range notes {
				notes[i] = md(notes[i])
			}
			fmt.Fprintf(&b, "| %s | %d of %d | %s | %s | %s | %s |\n", md(r.Tool), r.TP, r.Expected,
				pct(r.Precision), r.recallText(), r.wrongText(), strings.Join(notes, "; "))
		}
	}
	return b.String()
}

func JSON(c Card) ([]byte, error) {
	clean := func(f *float64) {
		if math.IsNaN(*f) {
			*f = -1
		}
	}
	tools := append([]ToolTotal(nil), c.Tools...)
	for i := range tools {
		clean(&tools[i].Precision)
		clean(&tools[i].Recall)
	}
	scens := make([]Scenario, len(c.Scenarios))
	for i, sc := range c.Scenarios {
		sc.Rows = append([]Row(nil), sc.Rows...)
		for j := range sc.Rows {
			clean(&sc.Rows[j].Precision)
			clean(&sc.Rows[j].Recall)
		}
		scens[i] = sc
	}
	c.Tools, c.Scenarios = tools, scens
	return json.MarshalIndent(c, "", "  ")
}

// Write saves scorecard.md, scorecard.html and scorecard.json in dir.
func Write(dir string, c Card) error {
	js, err := JSON(c)
	if err != nil {
		return err
	}
	files := map[string][]byte{
		"scorecard.md":   []byte(Markdown(c)),
		"scorecard.html": []byte(HTML(c)),
		"scorecard.json": append(js, '\n'),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func holdoutNote(key string) string {
	switch key {
	case "":
		return ""
	case "mixed":
		return "Runs came from different holdout keys, or some from public seeds."
	}
	return "Seeds were derived from holdout key " + key + ", so no tool could have been tuned to these worlds."
}
