package report

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

type Change struct {
	Tool       string  `json:"tool"`
	Scenario   string  `json:"scenario"`
	Regression bool    `json:"regression"`
	What       string  `json:"what"`
	RecallFrom float64 `json:"recall_from"`
	RecallTo   float64 `json:"recall_to"`
	FPFrom     float64 `json:"false_positives_per_run_from"`
	FPTo       float64 `json:"false_positives_per_run_to"`
}

// Diff compares two scorecards pair by pair. Counts are per run, so a
// before and after with different -repeat values still line up. tolerance
// is how much recall may drop (0.05 = five points) before it counts.
func Diff(old, cur Card, tolerance float64) []Change {
	index := func(c Card) map[string]Row {
		m := map[string]Row{}
		for _, sc := range c.Scenarios {
			for _, r := range sc.Rows {
				m[r.Tool+"\x00"+sc.ID] = r
			}
		}
		return m
	}
	before, after := index(old), index(cur)
	var keys []string
	for k := range after {
		keys = append(keys, k)
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	var out []Change
	for _, k := range keys {
		parts := strings.SplitN(k, "\x00", 2)
		a, hadA := before[k]
		b, hasB := after[k]
		ch := Change{Tool: parts[0], Scenario: parts[1]}
		switch {
		case !hadA:
			ch.What = "new"
			out = append(out, ch)
			continue
		case !hasB:
			ch.What = "no longer run"
			out = append(out, ch)
			continue
		}
		ch.RecallFrom, ch.RecallTo = a.Recall, b.Recall
		ch.FPFrom = float64(a.FP) / float64(a.Runs)
		ch.FPTo = float64(b.FP) / float64(b.Runs)
		var what []string
		if !math.IsNaN(a.Recall) && !math.IsNaN(b.Recall) {
			if b.Recall < a.Recall-tolerance {
				what = append(what, fmt.Sprintf("recall %s → %s", pct(a.Recall), pct(b.Recall)))
				ch.Regression = true
			} else if b.Recall > a.Recall+tolerance {
				what = append(what, fmt.Sprintf("recall %s → %s", pct(a.Recall), pct(b.Recall)))
			}
		}
		if ch.FPTo > ch.FPFrom+0.5 {
			what = append(what, fmt.Sprintf("wrong per run %.1f → %.1f", ch.FPFrom, ch.FPTo))
			ch.Regression = true
		} else if ch.FPTo < ch.FPFrom-0.5 {
			what = append(what, fmt.Sprintf("wrong per run %.1f → %.1f", ch.FPFrom, ch.FPTo))
		}
		if b.Silent > 0 && a.Silent == 0 {
			what = append(what, "new silent failure")
			ch.Regression = true
		}
		if len(b.Errors) > 0 && len(a.Errors) == 0 {
			what = append(what, "new error: "+b.Errors[0])
			ch.Regression = true
		}
		if len(what) == 0 {
			continue
		}
		ch.What = strings.Join(what, "; ")
		out = append(out, ch)
	}
	return out
}
