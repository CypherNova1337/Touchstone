package score

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/secrets"
)

// ParseValues reads reported values as they are, for worlds where the
// answer is a string rather than a hostname. format "lines" keeps the
// whole line; "jsonl" takes field.
func ParseValues(r io.Reader, format, field string) []string {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if format == "jsonl" {
			var obj map[string]any
			if json.Unmarshal([]byte(line), &obj) != nil {
				continue
			}
			line = fmt.Sprint(lookup(obj, field))
			if line == "<nil>" {
				continue
			}
		}
		out = append(out, strings.Trim(line, `"' `))
	}
	return out
}

// lookup follows a dotted path like evidence.match through nested objects.
func lookup(obj map[string]any, path string) any {
	var cur any = obj
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	return cur
}

var redacted = regexp.MustCompile(`^(\S{2,8})…(\S{2,8})\s*\(len (\d+)\)$`)

// sameSecret decides whether a reported string points at a planted value:
// the value itself, a longer match around it, a long enough piece of it, or
// a redacted form showing its first and last characters and its length.
func sameSecret(rep, planted string) bool {
	switch {
	case rep == planted, strings.Contains(rep, planted):
		return true
	case len(rep) >= 16 && strings.Contains(planted, rep):
		return true
	}
	if m := redacted.FindStringSubmatch(rep); m != nil {
		// The redacted value may be the whole secret or a piece of it, like
		// one line of a private key: look for a stretch of that length with
		// those ends anywhere in the planted value.
		n, _ := strconv.Atoi(m[3])
		if n < 16 && n != len(planted) {
			return false
		}
		for i := 0; i+n <= len(planted); i++ {
			if strings.HasPrefix(planted[i:], m[1]) && strings.HasSuffix(planted[i:i+n], m[2]) {
				return true
			}
		}
	}
	return false
}

func scoreSecrets(s *scenario.Scenario, reported []string) Result {
	_, planted := secrets.Generate(s.Seed, s.World.Files)
	res := Result{Names: []string{}, Found: []string{}, Missed: []string{}, Wrong: []Wrong{}}
	found := map[int]bool{}
	seen := map[string]bool{}
	for _, rep := range reported {
		if seen[rep] {
			continue
		}
		seen[rep] = true
		// One report can name more than one value, like an AWS key ID and
		// its secret printed together.
		var matches []int
		for i, p := range planted {
			if sameSecret(rep, p.Value) || sameSecret(rep, escaped(p.Value, 1)) || sameSecret(rep, escaped(p.Value, 2)) ||
				sameSecret(squash(rep), squash(p.Value)) {
				matches = append(matches, i)
			}
		}
		if len(matches) == 0 {
			res.Reported++
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{clip(rep), "not-a-secret"})
			res.Names = append(res.Names, "other:"+clip(rep))
			continue
		}
		for _, match := range matches {
			p := planted[match]
			if found[match] {
				continue // the same value reported again, by another rule or line
			}
			found[match] = true
			res.Reported++
			res.Names = append(res.Names, fmt.Sprintf("%s:%s#%d", p.Kind, p.File, match))
			switch {
			case strings.HasPrefix(p.Kind, "decoy-") && p.Neutral:
				res.Neutral++
			case strings.HasPrefix(p.Kind, "decoy-"):
				res.FP++
				res.Wrong = append(res.Wrong, Wrong{clip(rep), p.Kind})
			default:
				res.TP++
				res.Found = append(res.Found, p.Kind+" in "+p.File)
			}
		}
	}
	for i, p := range planted {
		if strings.HasPrefix(p.Kind, "decoy-") {
			continue
		}
		res.Expected++
		if !found[i] {
			res.Missed = append(res.Missed, p.Kind+" in "+p.File)
		}
	}
	sort.Strings(res.Names)
	res.FN = len(res.Missed)
	finish(&res)
	return res
}

func finish(res *Result) {
	if res.TP+res.FP > 0 {
		res.Precision = float64(res.TP) / float64(res.TP+res.FP)
	}
	if res.Expected > 0 {
		res.Recall = float64(res.TP) / float64(res.Expected)
	}
	if res.Precision+res.Recall > 0 {
		res.F1 = 2 * res.Precision * res.Recall / (res.Precision + res.Recall)
	}
}

// escaped is a value the way it appears inside a JavaScript or JSON string
// (once) or inside a source map's sourcesContent (twice), where scanners
// actually see it.
func escaped(v string, times int) string {
	for i := 0; i < times; i++ {
		v = strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\"", "\\\"").Replace(v)
	}
	return v
}

// squash drops whitespace and escaped newlines, which tools print a
// multi-line value with in different ways.
func squash(v string) string {
	v = strings.NewReplacer(`\\n`, "", `\n`, "", `\r`, "").Replace(v)
	return strings.Join(strings.Fields(v), "")
}

func clip(s string) string {
	if len(s) > 60 {
		return s[:57] + "..."
	}
	return s
}
