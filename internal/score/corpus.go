package score

import (
	"regexp"
	"sort"

	"github.com/CypherNova1337/touchstone/internal/corpus"
	"github.com/CypherNova1337/touchstone/internal/scenario"
)

var caseFile = regexp.MustCompile(`case-\d{4}\.txt`)

// scoreCorpus grades a patterns world: each reported line names the case
// file it matched in, and every case counts once.
func scoreCorpus(s *scenario.Scenario, reported []string) Result {
	cases := corpus.Build(s.Seed, *s.World.Corpus)
	byFile := map[string]corpus.Case{}
	for _, c := range cases {
		byFile[c.File] = c
	}
	res := Result{Names: []string{}, Found: []string{}, Missed: []string{}, Wrong: []Wrong{}}
	seen := map[string]bool{}
	for _, rep := range reported {
		f := caseFile.FindString(rep)
		c, ok := byFile[f]
		if !ok {
			if !seen[rep] {
				seen[rep] = true
				res.Reported++
				res.FP++
				res.Wrong = append(res.Wrong, Wrong{clip(rep), "not-a-case"})
				res.Names = append(res.Names, "other:"+clip(rep))
			}
			continue
		}
		if seen[f] {
			continue
		}
		seen[f] = true
		res.Reported++
		res.Names = append(res.Names, f)
		switch {
		case c.Neutral:
			res.Neutral++
		case c.Match:
			res.TP++
			res.Found = append(res.Found, c.File+" "+clip(c.Line))
		default:
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{c.File + " " + clip(c.Line), c.Kind})
		}
	}
	for _, c := range cases {
		if !c.Match {
			continue
		}
		res.Expected++
		if !seen[c.File] {
			res.Missed = append(res.Missed, c.File+" "+clip(c.Line))
		}
	}
	sort.Strings(res.Names)
	res.FN = len(res.Missed)
	finish(&res)
	return res
}
