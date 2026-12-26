// Package corpus builds the worlds of the patterns track: one category of
// pattern (redirect parameters, AWS keys, ...) and a set of one-line cases,
// some of which a pattern for that category should match and some of which
// it shouldn't. Everything comes from the scenario's seed.
package corpus

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/secrets"
)

// Spec is the corpus part of a scenario.
type Spec struct {
	Category string   `yaml:"category"`
	Match    []string `yaml:"match"`   // extra lines that should match
	NoMatch  []string `yaml:"nomatch"` // extra lines that shouldn't
	Neutral  []string `yaml:"neutral"` // extra lines that score neither way
}

// Case is one line of the corpus, written to its own file.
type Case struct {
	File    string `json:"file"`
	Line    string `json:"line"`
	Kind    string `json:"kind"`
	Match   bool   `json:"match"`
	Neutral bool   `json:"neutral,omitempty"`
}

// Param categories: a conservative list of parameter names nearly every
// list agrees on, and ordinary parameters whose names merely end with one
// of them, which an unanchored pattern like (id|to)= also matches.
var paramCategories = map[string]struct{ core, collide []string }{
	"redirect": {
		core:    []string{"next", "url", "redirect", "redirect_uri", "redirect_url", "return", "return_to", "returnTo", "return_url", "goto", "dest", "destination", "continue", "redir", "rurl", "forward"},
		collide: []string{"photo", "logo", "auto", "layout", "interval", "preview"},
	},
	"ssrf": {
		core:    []string{"url", "uri", "host", "callback", "proxy", "feed", "domain", "site", "dest", "endpoint"},
		collide: []string{"photo", "layout", "preview", "ghost", "opposite"},
	},
	"lfi": {
		core:    []string{"file", "filename", "path", "page", "include", "doc", "document", "folder", "template", "dir", "inc"},
		collide: []string{"paid", "valid", "android", "nickname", "prototype"},
	},
	"rce": {
		core:    []string{"cmd", "exec", "command", "execute", "ping", "run", "shell", "code", "func", "payload"},
		collide: []string{"tip", "zip", "blog", "catalog", "zipcode", "barcode"},
	},
	"ssti": {
		core:    []string{"template", "preview", "layout", "view", "content"},
		collide: []string{"paid", "nickname", "lifestyle", "homepage", "interview"},
	},
	"idor": {
		core:    []string{"id", "uid", "user_id", "account_id", "order_id", "invoice_id", "customer_id", "doc_id", "file_id"},
		collide: []string{"paid", "valid", "android", "hotkey", "monkey"},
	},
}

// Secret categories: which planted kinds are real finds, and which decoys
// sit next to them.
var secretCategories = map[string]struct{ kinds, decoys, neutral []string }{
	"aws-keys":      {kinds: []string{"aws-access-key"}, decoys: []string{"aws-example"}},
	"github":        {kinds: []string{"github-token", "github-fine-grained"}, decoys: []string{"github-placeholder"}},
	"gitlab":        {kinds: []string{"gitlab-token"}},
	"slack-token":   {kinds: []string{"slack-bot-token"}},
	"slack-webhook": {kinds: []string{"slack-webhook"}},
	"stripe":        {kinds: []string{"stripe-live"}, decoys: []string{"stripe-publishable"}, neutral: []string{"stripe-test"}},
	"google-api":    {kinds: []string{"google-api-key"}},
	"sendgrid":      {kinds: []string{"sendgrid"}},
	"npm":           {kinds: []string{"npm-token"}},
	"jwt":           {kinds: []string{"jwt"}},
	"private-key":   {kinds: []string{"private-key"}},
}

// Categories lists every category a scenario can use.
func Categories() []string {
	var out []string
	for c := range paramCategories {
		out = append(out, c)
	}
	for c := range secretCategories {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// Known reports whether category exists.
func Known(category string) bool {
	_, p := paramCategories[category]
	_, s := secretCategories[category]
	return p || s
}

var (
	hosts = []string{"shop.test", "www.shop.test", "api.shop.test", "app.shop.test", "static.shop.test"}
	paths = []string{"login", "account/settings", "search", "checkout", "api/v2/items", "go", "out", "media/view", "export", "admin/tools"}
	vals  = []string{"1", "42", "home", "/dashboard", "https%3A%2F%2Fshop.test%2F", "abc123", "en", "true"}
	// Decoys get plain values: a URL in any parameter is a hint in itself.
	plain = []string{"1", "42", "abc123", "true", "blue"}
	// Plain text that shares words with careless keyword patterns.
	prose = []string{
		"Kids under 12 ride free on weekends.",
		"The algorithm picks the next item for you.",
		"Set the key id in your settings page.",
		"Our travel kit includes a passport holder.",
		"Read the docs before you change the config.",
		"Please return the form by Friday.",
		"Click continue to finish checkout.",
		"Add the token to your cart to redeem it.",
		"Run the shell script from the project folder.",
		"Store your aws_access_key_id in the credentials file, never in code.",
		"Never commit a secret or private key to git.",
		"See the GitHub token docs for scopes.",
	}
)

func pick[T any](r *rand.Rand, xs []T) T { return xs[r.Intn(len(xs))] }

// Build makes every case of a corpus.
func Build(seed int64, s Spec) []Case {
	r := rand.New(rand.NewSource(seed))
	var cases []Case
	add := func(kind, line string, match, neutral bool) {
		cases = append(cases, Case{Kind: kind, Line: line, Match: match, Neutral: neutral})
	}
	if p, ok := paramCategories[s.Category]; ok {
		for _, name := range p.core {
			add("param", fmt.Sprintf("https://%s/%s?%s=%s", pick(r, hosts), pick(r, paths), name, pick(r, vals)), true, false)
			add("param-later", fmt.Sprintf("https://%s/%s?utm_campaign=spring&%s=%s", pick(r, hosts), pick(r, paths), name, pick(r, vals)), true, false)
			add("param-relative", fmt.Sprintf("/%s?%s=%s", pick(r, paths), name, pick(r, vals)), true, false)
		}
		for _, name := range p.collide {
			add("decoy-collision", fmt.Sprintf("https://%s/%s?%s=%s", pick(r, hosts), pick(r, paths), name, pick(r, plain)), false, false)
			add("decoy-collision", fmt.Sprintf("https://%s/%s?utm_campaign=spring&%s=%s", pick(r, hosts), pick(r, paths), name, pick(r, plain)), false, false)
		}
		for i, name := range p.core {
			if i%2 == 0 {
				add("decoy-path", fmt.Sprintf("https://%s/%s/%s.html", pick(r, hosts), name, pick(r, paths)), false, false)
			} else {
				add("decoy-value", fmt.Sprintf("https://%s/search?utm_term=%s", pick(r, hosts), name), false, false)
			}
		}
		for i := 0; i < 4; i++ {
			add("decoy-prose", pick(r, prose), false, false)
		}
	}
	if sc, ok := secretCategories[s.Category]; ok {
		for _, kind := range sc.kinds {
			for _, ctx := range []string{"js", "json", "env", "query", "bare"} {
				v := secrets.SecretKinds[kind](r)
				add(kind, inContext(ctx, kind, v), true, false)
			}
			v := secrets.SecretKinds[kind](r)
			if t := truncated(v); t != "" {
				add("decoy-truncated", inContext("js", kind, t), false, false)
			}
		}
		for _, d := range sc.decoys {
			for _, ctx := range []string{"js", "env"} {
				add("decoy-"+d, inContext(ctx, d, secrets.DecoyKinds[d](r)), false, false)
			}
		}
		for _, d := range sc.neutral {
			add("neutral-"+d, inContext("js", d, secrets.DecoyKinds[d](r)), false, true)
		}
		for _, line := range prose {
			add("decoy-prose", line, false, false)
		}
		for _, d := range []string{"sha256", "uuid", "integrity", "git-sha"} {
			add("decoy-"+d, inContext("js", d, secrets.DecoyKinds[d](r)), false, false)
		}
	}
	for _, l := range s.Match {
		add("listed", l, true, false)
	}
	for _, l := range s.NoMatch {
		add("decoy-listed", l, false, false)
	}
	for _, l := range s.Neutral {
		add("neutral-listed", l, false, true)
	}
	r.Shuffle(len(cases), func(i, j int) { cases[i], cases[j] = cases[j], cases[i] })
	for i := range cases {
		cases[i].File = fmt.Sprintf("case-%04d.txt", i+1)
	}
	return cases
}

// truncated cuts the random part of a token short, so it no longer has the
// right length. Formats without a fixed length are left out.
func truncated(v string) string {
	switch {
	case strings.HasPrefix(v, "AKIA"), strings.HasPrefix(v, "ghp_"), strings.HasPrefix(v, "npm_"),
		strings.HasPrefix(v, "AIza"), strings.HasPrefix(v, "glpat-"):
		return v[:len(v)-6]
	}
	return ""
}

func inContext(ctx, kind, v string) string {
	key := strings.ReplaceAll(strings.ToUpper(kind), "-", "_")
	if strings.Contains(v, "\n") {
		v = strings.ReplaceAll(v, "\n", `\n`)
	}
	switch ctx {
	case "json":
		return fmt.Sprintf(`{"name":"svc","%s":"%s"}`, strings.ToLower(key), v)
	case "env":
		return key + "=" + v
	case "query":
		return "https://shop.test/api/hook?key=" + v
	case "bare":
		return v
	}
	return fmt.Sprintf(`const %s = "%s";`, strings.ToLower(strings.ReplaceAll(key, "_", "")), v)
}
