// Package secrets builds the files of a secrets world: minified bundles,
// source maps, env and config files with secrets planted at known places,
// among the things scanners usually mistake for secrets. Everything comes
// from the scenario's seed, so the files and the answer key always match.
// The planted values have real formats but are random; none of them work.
package secrets

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"math/rand"
	"sort"
	"strings"
)

// Planted is one value placed in a file.
type Planted struct {
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	File    string `json:"file"`
	Neutral bool   `json:"neutral,omitempty"` // scores neither way
}

// File describes one generated file in a scenario.
type File struct {
	Name    string   `yaml:"name"`
	Kind    string   `yaml:"kind"`  // bundle, sourcemap, env, config
	Size    int      `yaml:"size"`  // approximate bytes of filler
	Lines   int      `yaml:"lines"` // bundle: 1 for a single minified line
	Secrets []string `yaml:"secrets"`
	Decoys  []string `yaml:"decoys"`
}

// SecretKinds are the secret formats that can be planted.
var SecretKinds = map[string]func(*rand.Rand) string{
	"aws-access-key": func(r *rand.Rand) string { return "AKIA" + pick(r, upperDigits27, 16) },
	"aws-secret-key": func(r *rand.Rand) string { return pick(r, b64chars, 40) },
	"github-token":   func(r *rand.Rand) string { return "ghp_" + pick(r, alnum, 36) },
	"github-fine-grained": func(r *rand.Rand) string {
		return "github_pat_" + pick(r, alnum, 22) + "_" + pick(r, alnum, 59)
	},
	"gitlab-token": func(r *rand.Rand) string { return "glpat-" + pick(r, alnum+"_-", 20) },
	"slack-bot-token": func(r *rand.Rand) string {
		return "xoxb-" + pick(r, digits, 12) + "-" + pick(r, digits, 13) + "-" + pick(r, alnum, 24)
	},
	"slack-webhook": func(r *rand.Rand) string {
		return "https://hooks.slack.com/services/T" + pick(r, upperDigits, 8) + "/B" + pick(r, upperDigits, 10) + "/" + pick(r, alnum, 24)
	},
	"stripe-live":    func(r *rand.Rand) string { return "sk_live_" + pick(r, alnum, 99) },
	"google-api-key": func(r *rand.Rand) string { return "AIza" + pick(r, alnum+"_-", 35) },
	"sendgrid":       func(r *rand.Rand) string { return "SG." + pick(r, alnum+"_-", 22) + "." + pick(r, alnum+"_-", 43) },
	"npm-token":      func(r *rand.Rand) string { return "npm_" + pick(r, alnum, 36) },
	"jwt":            jwt,
	"private-key":    privateKey,
}

// DecoyKinds look like secrets but aren't, or are public by design.
var DecoyKinds = map[string]func(*rand.Rand) string{
	"aws-example":        func(*rand.Rand) string { return "AKIAIOSFODNN7EXAMPLE" },
	"aws-example-secret": func(*rand.Rand) string { return "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" },
	"github-placeholder": func(*rand.Rand) string { return "ghp_" + strings.Repeat("x", 36) },
	"api-key-placeholder": func(*rand.Rand) string {
		return "YOUR_API_KEY_HERE"
	},
	"stripe-publishable": func(r *rand.Rand) string { return "pk_live_" + pick(r, alnum, 99) },
	"sha256":             func(r *rand.Rand) string { return pick(r, "0123456789abcdef", 64) },
	"git-sha":            func(r *rand.Rand) string { return pick(r, "0123456789abcdef", 40) },
	"integrity":          func(r *rand.Rand) string { return "sha384-" + pick(r, b64chars, 64) },
	"uuid": func(r *rand.Rand) string {
		h := pick(r, "0123456789abcdef", 32)
		return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:]
	},
	"data-uri": func(r *rand.Rand) string {
		b := make([]byte, 90)
		r.Read(b)
		return "data:image/png;base64," + base64.StdEncoding.EncodeToString(b)
	},
	// Test-mode keys only work against a sandbox; whether to report them is
	// a policy choice, so they score neither way.
	"stripe-test": func(r *rand.Rand) string { return "sk_test_" + pick(r, alnum, 99) },
}

var neutralDecoys = map[string]bool{"stripe-test": true}

const (
	alnum         = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	digits        = "0123456789"
	upperDigits   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	upperDigits27 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	b64chars      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)

func pick(r *rand.Rand, set string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = set[r.Intn(len(set))]
	}
	return string(b)
}

func jwt(r *rand.Rand) string {
	enc := base64.RawURLEncoding
	head := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	body := enc.EncodeToString([]byte(fmt.Sprintf(`{"sub":"%d","role":"admin","iat":%d}`, 1000+r.Intn(9000), 1760000000+r.Intn(1e6))))
	sig := make([]byte, 32)
	r.Read(sig)
	return head + "." + body + "." + enc.EncodeToString(sig)
}

// privateKey makes a real 2048-bit RSA key from the seed, so tools that
// parse keys before reporting them accept it. crypto/rsa ignores custom
// randomness, so the primes are drawn here.
func privateKey(r *rand.Rand) string {
	for {
		p, q := prime(r, 1024), prime(r, 1024)
		if p.Cmp(q) == 0 {
			continue
		}
		one := big.NewInt(1)
		n := new(big.Int).Mul(p, q)
		phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
		d := new(big.Int).ModInverse(big.NewInt(65537), phi)
		if d == nil {
			continue
		}
		key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: 65537}, D: d, Primes: []*big.Int{p, q}}
		key.Precompute()
		if key.Validate() != nil {
			continue
		}
		return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})))
	}
}

func prime(r *rand.Rand, bits int) *big.Int {
	buf := make([]byte, bits/8)
	for {
		r.Read(buf)
		buf[0] |= 0xc0
		buf[len(buf)-1] |= 1
		if p := new(big.Int).SetBytes(buf); p.ProbablyPrime(20) {
			return p
		}
	}
}

// jsKey is the property name a secret of this kind usually sits under.
var jsKey = map[string]string{
	"aws-access-key": "accessKeyId", "aws-secret-key": "secretAccessKey", "github-token": "githubToken",
	"github-fine-grained": "ghToken", "gitlab-token": "gitlabToken", "slack-bot-token": "slackToken",
	"slack-webhook": "webhookUrl", "stripe-live": "stripeSecret", "google-api-key": "mapsApiKey",
	"sendgrid": "sendgridKey", "npm-token": "npmToken", "jwt": "serviceToken", "private-key": "signingKey",
	"aws-example": "accessKeyId", "aws-example-secret": "secretAccessKey", "github-placeholder": "githubToken",
	"api-key-placeholder": "apiKey", "stripe-publishable": "stripePublishableKey", "stripe-test": "stripeSecret",
	"sha256": "contentHash", "git-sha": "commit", "integrity": "integrity", "uuid": "requestId", "data-uri": "logo",
}

var envKey = map[string]string{
	"aws-access-key": "AWS_ACCESS_KEY_ID", "aws-secret-key": "AWS_SECRET_ACCESS_KEY", "github-token": "GITHUB_TOKEN",
	"github-fine-grained": "GH_TOKEN", "gitlab-token": "GITLAB_TOKEN", "slack-bot-token": "SLACK_BOT_TOKEN",
	"slack-webhook": "SLACK_WEBHOOK_URL", "stripe-live": "STRIPE_SECRET_KEY", "google-api-key": "GOOGLE_API_KEY",
	"sendgrid": "SENDGRID_API_KEY", "npm-token": "NPM_TOKEN", "jwt": "SERVICE_JWT", "private-key": "SIGNING_KEY",
	"aws-example": "AWS_ACCESS_KEY_ID_EXAMPLE", "aws-example-secret": "AWS_SECRET_ACCESS_KEY_EXAMPLE",
	"github-placeholder": "GITHUB_TOKEN_EXAMPLE", "api-key-placeholder": "API_KEY", "stripe-publishable": "STRIPE_PUBLISHABLE_KEY",
	"stripe-test": "STRIPE_TEST_KEY", "sha256": "BUILD_HASH", "git-sha": "GIT_COMMIT", "integrity": "ASSET_INTEGRITY",
	"uuid": "INSTANCE_ID", "data-uri": "LOGO_DATA",
}

// Generate builds every file and the list of what was planted where.
func Generate(seed int64, files []File) (map[string][]byte, []Planted) {
	out := map[string][]byte{}
	var planted []Planted
	for i, f := range files {
		r := rand.New(rand.NewSource(seed*1000 + int64(i)))
		var items []Planted
		for _, k := range f.Secrets {
			items = append(items, Planted{Kind: k, Value: SecretKinds[k](r), File: f.Name})
		}
		for _, k := range f.Decoys {
			items = append(items, Planted{Kind: "decoy-" + k, Value: DecoyKinds[k](r), File: f.Name, Neutral: neutralDecoys[k]})
		}
		r.Shuffle(len(items), func(a, b int) { items[a], items[b] = items[b], items[a] })
		switch f.Kind {
		case "env":
			out[f.Name] = envFile(r, items)
		case "sourcemap":
			out[f.Name] = sourceMap(r, f, items)
		default:
			out[f.Name] = bundle(r, f, items)
		}
		planted = append(planted, items...)
	}
	sort.SliceStable(planted, func(a, b int) bool { return planted[a].File < planted[b].File })
	return out, planted
}

func baseKind(k string) string { return strings.TrimPrefix(k, "decoy-") }

func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// filler returns minified-looking JavaScript of roughly n bytes.
func filler(r *rand.Rand, n int) string {
	var b strings.Builder
	idents := []string{"e", "t", "n", "r", "o", "i", "a", "s", "u", "c", "l", "f"}
	words := []string{"render", "useState", "props", "children", "default", "exports", "createElement",
		"Promise", "resolve", "then", "catch", "fetch", "headers", "method", "JSON", "stringify",
		"length", "push", "prototype", "call", "apply", "Object", "defineProperty", "webpack"}
	for b.Len() < n {
		id := idents[r.Intn(len(idents))] + idents[r.Intn(len(idents))]
		switch r.Intn(6) {
		case 0:
			fmt.Fprintf(&b, "function %s(%s,%s){return %s.%s(%s)}", id, idents[r.Intn(12)], idents[r.Intn(12)], idents[r.Intn(12)], words[r.Intn(len(words))], idents[r.Intn(12)])
		case 1:
			fmt.Fprintf(&b, "var %s=%d,%s=%q;", id, r.Intn(100000), id+"x", words[r.Intn(len(words))])
		case 2:
			fmt.Fprintf(&b, "%s.%s=function(){this.%s=!0};", id, words[r.Intn(len(words))], words[r.Intn(len(words))])
		case 3:
			fmt.Fprintf(&b, "if(%s&&%s.%s>%d){%s++}", id, id, words[r.Intn(len(words))], r.Intn(50), idents[r.Intn(12)])
		case 4:
			fmt.Fprintf(&b, "%s[%q]=[%d,%d,%d];", id, words[r.Intn(len(words))], r.Intn(999), r.Intn(999), r.Intn(999))
		default:
			fmt.Fprintf(&b, "const %s=%s=>%s*%d;", id, idents[r.Intn(12)], idents[r.Intn(12)], 2+r.Intn(9))
		}
	}
	return b.String()
}

// bundle spreads the items through filler, each as a property of a
// config object, the way bundlers inline environment values.
func bundle(r *rand.Rand, f File, items []Planted) []byte {
	size := f.Size
	if size <= 0 {
		size = 20000
	}
	var b strings.Builder
	b.WriteString("/*! app bundle */\n")
	gap := size / (len(items) + 1)
	for _, it := range items {
		b.WriteString(filler(r, gap))
		fmt.Fprintf(&b, "var cfg%d={%s:%s,env:\"production\"};", r.Intn(1000), jsKey[baseKind(it.Kind)], jsString(it.Value))
	}
	b.WriteString(filler(r, gap))
	b.WriteString("\n//# sourceMappingURL=app.min.js.map\n")
	text := b.String()
	if f.Lines > 1 {
		text = wrap(text, len(text)/f.Lines+1)
	}
	return []byte(text)
}

// wrap breaks text at statement ends, never inside a planted string.
func wrap(text string, width int) string {
	var out strings.Builder
	n, inString := 0, false
	for i := 0; i < len(text); i++ {
		c := text[i]
		out.WriteByte(c)
		n++
		if c == '"' && (i == 0 || text[i-1] != '\\') {
			inString = !inString
		}
		if !inString && c == ';' && n >= width {
			out.WriteByte('\n')
			n = 0
		}
	}
	return out.String()
}

func envFile(r *rand.Rand, items []Planted) []byte {
	var b strings.Builder
	b.WriteString("# production settings\nNODE_ENV=production\nPORT=8080\nLOG_LEVEL=info\n")
	for _, it := range items {
		v := it.Value
		if strings.Contains(v, "\n") {
			v = "\"" + strings.ReplaceAll(v, "\n", "\\n") + "\""
		}
		fmt.Fprintf(&b, "%s=%s\n", envKey[baseKind(it.Kind)], v)
	}
	fmt.Fprintf(&b, "CACHE_TTL=%d\nFEATURE_FLAGS=search,checkout\n", 60+r.Intn(600))
	return []byte(b.String())
}

// sourceMap hides the items in the original source carried by a source
// map, where they appear escaped inside a JSON string.
func sourceMap(r *rand.Rand, f File, items []Planted) []byte {
	var src strings.Builder
	src.WriteString("// src/config.ts\nimport { createClient } from \"./client\";\n\n")
	for _, it := range items {
		fmt.Fprintf(&src, "export const %s = %s;\n", jsKey[baseKind(it.Kind)], jsString(it.Value))
	}
	src.WriteString("\nexport default createClient({ retries: 3 });\n")
	mappings := strings.Repeat("AAAA,CAAC,EAAE;", 1+f.Size/15)
	m := map[string]any{
		"version": 3, "file": "app.min.js", "sources": []string{"src/config.ts", "src/main.ts"},
		"sourcesContent": []string{src.String(), filler(r, 2000)}, "names": []string{}, "mappings": mappings,
	}
	b, _ := json.Marshal(m)
	return b
}

// Fingerprint is how a redacting tool might print a value: the first and
// last four characters and the length.
func Fingerprint(v string) string {
	if len(v) < 12 {
		return ""
	}
	return v[:4] + "…" + v[len(v)-4:] + " (len " + fmt.Sprint(len(v)) + ")"
}
