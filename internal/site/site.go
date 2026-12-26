// Package site turns a results folder into the static scorecard site
// published with each release: one leaderboard per track, a full
// scorecard per track, and the raw JSON behind them.
package site

import (
	"bytes"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/CypherNova1337/touchstone/internal/report"
	"github.com/CypherNova1337/touchstone/internal/runner"
)

// Tracks are listed in this order, with what each one measures.
var Tracks = []struct{ ID, Name, About string }{
	{"dns", "Subdomain discovery", "Brute force and permutation against wildcards, lying and flaky resolvers, CNAME chains and IPv6-only hosts."},
	{"origin", "Origin discovery", "Finding the server behind a CDN among look-alike shops, redirectors, wildcard certificates and tarpits."},
	{"oast", "Blind SSRF", "Out-of-band callbacks over DNS and HTTP, delayed callbacks, and decoys that reflect or redirect."},
	{"cors", "CORS", "Reflected, null, prefix, suffix and unescaped-dot origin checks, next to servers that only look broken."},
	{"crlf", "CRLF injection", "Header injection through parameters and paths, a Unicode-only filter, and servers that strip line breaks."},
	{"hbh", "Hop-by-hop headers", "Proxies that drop the header they add when told to, next to pages that change size on every request."},
	{"exposure", "Exposed files", "Real .git, .env, phpinfo and actuator endpoints behind servers that answer 200 to everything."},
	{"takeover", "Subdomain takeover", "Dangling CNAMEs to hosting platforms, next to error pages that only look unclaimed."},
	{"secrets", "Secrets in files", "Live-format keys in minified bundles, source maps and env files, among example keys and hashes."},
	{"patterns", "Pattern collections", "gf patterns against corpora where every line is known to be a match or a near miss."},
}

var trackRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

type section struct {
	ID, Name, About string
	Card            report.Card
}

type index struct {
	Version   string
	Generated time.Time
	Holdout   string
	Runs      int
	Tools     int
	Worlds    int
	Sections  []section
	Repo      string
}

// Write builds the site from results into dir.
func Write(dir, version, repo string, results []runner.Result) error {
	byTrack := map[string][]runner.Result{}
	tools, worlds := map[string]bool{}, map[string]bool{}
	for _, r := range results {
		if !trackRe.MatchString(r.Track) {
			return fmt.Errorf("result for %s has an invalid track %q", r.Scenario, r.Track)
		}
		byTrack[r.Track] = append(byTrack[r.Track], r)
		tools[r.Tool] = true
		worlds[r.Scenario] = true
	}
	all := report.Build(results)
	idx := index{Version: version, Generated: all.Generated, Holdout: all.Holdout, Runs: len(results),
		Tools: len(tools), Worlds: len(worlds), Repo: repo}
	known := map[string]bool{}
	for _, t := range Tracks {
		known[t.ID] = true
		if rs := byTrack[t.ID]; len(rs) > 0 {
			idx.Sections = append(idx.Sections, section{t.ID, t.Name, t.About, report.Build(rs)})
		}
	}
	var extra []string
	for t := range byTrack {
		if !known[t] {
			extra = append(extra, t)
		}
	}
	sort.Strings(extra)
	for _, t := range extra {
		idx.Sections = append(idx.Sections, section{t, t, "", report.Build(byTrack[t])})
	}

	if err := os.MkdirAll(filepath.Join(dir, "tracks"), 0o755); err != nil {
		return err
	}
	var b bytes.Buffer
	if err := indexPage.Execute(&b, idx); err != nil {
		return err
	}
	files := map[string][]byte{"index.html": b.Bytes()}
	js, err := report.JSON(all)
	if err != nil {
		return err
	}
	files["scorecard.json"] = js
	for _, s := range idx.Sections {
		files[filepath.Join("tracks", s.ID+".html")] = []byte(report.HTML(s.Card))
		if files[filepath.Join("tracks", s.ID+".json")], err = report.JSON(s.Card); err != nil {
			return err
		}
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			return err
		}
	}
	return nil
}

var indexPage = template.Must(template.New("index").Funcs(report.Funcs).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Touchstone {{.Version}} scorecard</title>
<meta name="description" content="Known-answer scores for recon and web security tools, from Touchstone {{.Version}}.">
<style>` + report.Style + `
nav{display:flex;flex-wrap:wrap;gap:6px 14px;margin:0 0 8px}nav a{color:var(--mut);text-decoration:none}nav a:hover{color:var(--ink)}
.stats{display:flex;flex-wrap:wrap;gap:24px;margin:0 0 8px}.stats b{display:block;font-size:24px}
.about{color:var(--mut);margin:0 0 10px;max-width:760px}
a{color:inherit}a.more{font-size:14px}
footer{margin-top:48px;color:var(--mut);font-size:14px}
</style>
</head>
<body><main>
<h1>Touchstone {{.Version}}</h1>
<p class="sub">Known-answer scores for recon and web security tools · generated {{.Generated.Format "2006-01-02"}}{{with .Holdout}} · holdout key {{.}}{{end}}</p>
<div class="stats"><span><b>{{.Tools}}</b>tools</span><span><b>{{.Worlds}}</b>worlds</span><span><b>{{.Runs}}</b>runs</span><span><b>{{len .Sections}}</b>tracks</span></div>
{{if .Holdout}}<p class="about">Every world was run with a seed derived from a key that only the maintainer holds, so labels, values and addresses were new to every tool.</p>{{end}}
<nav>{{range .Sections}}<a href="#{{.ID}}">{{.Name}}</a>{{end}}</nav>
{{range .Sections}}
<h2 id="{{.ID}}">{{.Name}}</h2>
{{with .About}}<p class="about">{{.}}</p>{{end}}
<div class="scroll"><table>
<tr><th>Tool</th><th>Version</th><th>Precision</th><th>Recall</th><th>F1</th><th>Wrong</th><th>Silent</th></tr>
{{range .Card.Tools}}<tr>
<td><b>{{.Tool}}</b></td><td>{{.Version}}</td>
<td><div class="meter {{cls .Precision}}"><span><i style="width:{{w .Precision}}%"></i></span>{{pct .Precision}}</div></td>
<td><div class="meter {{cls .Recall}}"><span><i style="width:{{w .Recall}}%"></i></span>{{pct .Recall}}</div></td>
<td>{{printf "%.2f" .F1}}</td><td>{{.FP}}</td><td>{{.Silent}} / {{.Runs}}</td>
</tr>{{end}}
</table></div>
<p><a class="more" href="tracks/{{.ID}}.html">Every world in this track</a> · <a class="more" href="tracks/{{.ID}}.json">JSON</a></p>
{{end}}
<footer>
<p>Precision is how many reported answers were right, recall how many right answers were reported; both are summed over every run before dividing. Silent counts runs that exited cleanly with nothing to show while there was something to find.</p>
<p>{{with .Repo}}<a href="{{.}}">Source, scenarios and adapters</a> · <a href="{{.}}/blob/main/docs/scoring.md">How scoring works</a> · {{end}}<a href="scorecard.json">All results as JSON</a></p>
</footer>
</main></body></html>
`))
