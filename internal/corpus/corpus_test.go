package corpus

import (
	"regexp"
	"strings"
	"testing"
)

// reference is a correct pattern for each category. If the corpus is
// consistent, it matches every case that should match and nothing else.
var reference = map[string]string{
	"aws-keys":      `AKIA[0-9A-Z]{16}`,
	"github":        `gh[pousr]_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82}`,
	"gitlab":        `glpat-[0-9a-zA-Z_-]{20}`,
	"slack-token":   `xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}`,
	"slack-webhook": `https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[a-zA-Z0-9]{24}`,
	"stripe":        `sk_live_[0-9a-zA-Z]{24}`,
	"google-api":    `AIza[0-9A-Za-z_-]{35}`,
	"sendgrid":      `SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}`,
	"npm":           `npm_[0-9a-zA-Z]{36}`,
	"jwt":           `eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+`,
	"private-key":   `-----BEGIN [A-Z ]*PRIVATE KEY-----`,
}

func TestReferencePatternsScorePerfectly(t *testing.T) {
	for _, cat := range Categories() {
		pat := reference[cat]
		if p, ok := paramCategories[cat]; ok {
			pat = `(^|[?&;])(` + strings.Join(p.core, "|") + `)=`
		}
		re := regexp.MustCompile(pat)
		for seed := int64(1); seed <= 5; seed++ {
			for _, c := range Build(seed, Spec{Category: cat}) {
				if c.Neutral {
					continue
				}
				// AWS's example key is a valid key shape; a correct pattern
				// also has to skip it.
				got := re.MatchString(c.Line) && !strings.Contains(c.Line, "EXAMPLE") && !strings.Contains(c.Line, strings.Repeat("x", 36))
				if got != c.Match {
					t.Errorf("%s seed %d: %s (%s) matched=%v", cat, seed, c.Line, c.Kind, got)
				}
			}
		}
	}
}

func TestCollisionsAreNotCoreNames(t *testing.T) {
	for cat, p := range paramCategories {
		core := map[string]bool{}
		for _, n := range p.core {
			core[n] = true
		}
		for _, n := range p.collide {
			if core[n] {
				t.Errorf("%s: %s is both", cat, n)
			}
		}
	}
}

func TestBuildIsSeededAndNamed(t *testing.T) {
	a, b := Build(3, Spec{Category: "redirect"}), Build(3, Spec{Category: "redirect"})
	for i := range a {
		if a[i] != b[i] {
			t.Fatal("same seed must give the same corpus")
		}
	}
	if a[0].File != "case-0001.txt" {
		t.Fatalf("file %q", a[0].File)
	}
	c := Build(3, Spec{Category: "redirect", Match: []string{"/x?next=1"}, NoMatch: []string{"/next"}})
	if len(c) != len(a)+2 {
		t.Fatal("listed lines missing")
	}
}
