// Package site turns a results folder into the static scorecard site
// published with each release: one leaderboard per track, a full
// scorecard per track, and the raw JSON behind them.
package site

import (
	"bytes"
	"fmt"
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
	{"content", "Content discovery", "Hidden directories and files behind soft 404s, login walls, .php wildcards and rate limits."},
	{"sqli", "SQL injection", "A real MariaDB behind pages that show rows, errors, only found or not, or nothing at all, next to parameterised and filtered decoys."},
	{"xss", "Cross-site scripting", "Reflections in every HTML context, next to look-alikes that escape the right characters, strip the wrong ones, or aren't served as HTML."},
	{"ssti", "Template injection", "Real Jinja2, Mako and Tornado templates built from input, shown, hidden or blind, next to pages that pass input as a variable."},
	{"lfi", "Path traversal and file inclusion", "PHP include() and plain file reads over a make-believe filesystem, behind strip, reject, basename and allowlist filters, with wrappers, errors or silence."},
	{"redir", "Open redirect", "Redirects by header, meta refresh and script, behind the checks people write: starts with a slash, contains our domain, ends with it, and the ones that hold."},
	{"params", "Parameter discovery", "Pages that quietly read debug, admin and format switches, next to pages that echo every parameter and pages that never look the same twice."},
	{"cmdi", "Command injection", "A real shell in a sandbox with no network, behind pages that show output, only success or failure, or nothing, with blocklists and allowlists."},
	{"ports", "Port scanning", "Open ports across common, high and odd numbers, on hosts with many ports and hosts with none."},
	{"services", "Service detection", "Real banners and handshakes for SSH, FTP, SMTP, mail, HTTP, TLS, Redis and MySQL, on the ports you'd least expect."},
	{"exposure", "Exposed files", "Real .git, .env, phpinfo and actuator endpoints behind servers that answer 200 to everything."},
	{"takeover", "Subdomain takeover", "Dangling CNAMEs to hosting platforms, next to error pages that only look unclaimed."},
	{"secrets", "Secrets in files", "Live-format keys in minified bundles, source maps and env files, among example keys and hashes."},
	{"patterns", "Pattern collections", "gf patterns against corpora where every line is known to be a match or a near miss."},
}

var (
	trackRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	toolRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
)

type badgeRef struct{ Tool, Track string }

type section struct {
	ID, Name, About string
	Card            report.Card
}

type index struct {
	Board     []boardRow
	Charts    map[string][]point
	Badges    []badgeRef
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

	idx.Board = board(idx.Sections)
	idx.Charts = map[string][]point{}
	for _, sec := range idx.Sections {
		idx.Charts[sec.ID] = scatter(sec.Card)
	}
	for _, d := range []string{"tracks", "badges"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			return err
		}
	}
	if len(idx.Board) > 0 {
		idx.Badges = []badgeRef{{Tool: idx.Board[0].Tool, Track: ""}}
		for _, c := range idx.Board[0].Cells {
			if c.Has {
				idx.Badges = append(idx.Badges, badgeRef{Tool: idx.Board[0].Tool, Track: c.Track})
				break
			}
		}
	}
	var b bytes.Buffer
	if err := indexPage.Execute(&b, idx); err != nil {
		return err
	}
	files := map[string][]byte{}
	for _, row := range idx.Board {
		if !toolRe.MatchString(row.Tool) {
			return fmt.Errorf("tool name %q can't be a file name", row.Tool)
		}
		if err := os.MkdirAll(filepath.Join(dir, "badges", row.Tool), 0o755); err != nil {
			return err
		}
		files[filepath.Join("badges", row.Tool+".svg")] = []byte(badge("all tracks", row.Mean))
		for _, c := range row.Cells {
			if c.Has {
				files[filepath.Join("badges", row.Tool, c.Track+".svg")] = []byte(badge(c.Track, c.F1))
			}
		}
	}
	files["index.html"] = b.Bytes()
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
