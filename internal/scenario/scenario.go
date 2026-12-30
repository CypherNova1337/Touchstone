package scenario

import (
	"fmt"
	"math/rand"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/CypherNova1337/touchstone/internal/corpus"
	"github.com/CypherNova1337/touchstone/internal/secrets"
)

// Format is the version of the scenario file format this Touchstone reads.
// A file without a format field is read as format 1.
const Format = 1

type Scenario struct {
	Format      int     `yaml:"format"` // file format version; 1 when missing
	ID          string  `yaml:"id"`
	Track       string  `yaml:"track"`
	Title       string  `yaml:"title"`
	Description string  `yaml:"description"`
	Seed        int64   `yaml:"seed"`
	Subnet      string  `yaml:"subnet"`
	World       World   `yaml:"world"`
	Input       Input   `yaml:"input"`
	Truth       Truth   `yaml:"truth"`
	Selftest    []Probe `yaml:"selftest"`

	Path     string   `yaml:"-"`
	Wordlist []string `yaml:"-"`
}

type World struct {
	Zones     []Zone         `yaml:"zones"`
	Resolvers []Resolver     `yaml:"resolvers"`
	Site      Site           `yaml:"site"`
	Hosts     []WebHost      `yaml:"hosts"`
	Files     []secrets.File `yaml:"files"`  // secrets worlds: generated files handed to the tool
	Corpus    *corpus.Spec   `yaml:"corpus"` // patterns worlds: one-line cases, a file each
}

// FilesOnly reports a world with nothing to talk to, just files to read.
func (s *Scenario) FilesOnly() bool {
	return (len(s.World.Files) > 0 || s.World.Corpus != nil) && len(s.World.Resolvers) == 0 && len(s.World.Hosts) == 0
}

func (s *Scenario) validateCorpus() error {
	c := s.World.Corpus
	if c == nil {
		return nil
	}
	if len(s.World.Files) > 0 {
		return fmt.Errorf("a world has either files or a corpus, not both")
	}
	if !corpus.Known(c.Category) {
		return fmt.Errorf("corpus: unknown category %q (one of %s)", c.Category, strings.Join(corpus.Categories(), ", "))
	}
	for _, list := range [][]string{c.Match, c.NoMatch, c.Neutral} {
		if len(list) > 1000 {
			return fmt.Errorf("corpus: at most 1000 listed lines of each kind")
		}
		for _, l := range list {
			if l == "" || len(l) > 4096 || strings.ContainsAny(l, "\r\n\x00") {
				return fmt.Errorf("corpus: listed lines must be one non-empty line of up to 4 KB: %q", l)
			}
		}
	}
	return nil
}

var fileNameRe = regexp.MustCompile(`^\.?[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func (s *Scenario) validateFiles() error {
	seen := map[string]bool{}
	for _, f := range s.World.Files {
		if !fileNameRe.MatchString(f.Name) || strings.Contains(f.Name, "..") || seen[f.Name] {
			return fmt.Errorf("file %q: needs a unique plain file name", f.Name)
		}
		seen[f.Name] = true
		switch f.Kind {
		case "", "bundle", "config", "env", "sourcemap":
		default:
			return fmt.Errorf("file %q: kind must be bundle, config, env or sourcemap", f.Name)
		}
		if f.Size < 0 || f.Size > 8<<20 || f.Lines < 0 || f.Lines > 100000 {
			return fmt.Errorf("file %q: size must be up to 8 MB and lines up to 100000", f.Name)
		}
		for _, k := range f.Secrets {
			if secrets.SecretKinds[k] == nil {
				return fmt.Errorf("file %q: unknown secret kind %q", f.Name, k)
			}
		}
		for _, k := range f.Decoys {
			if secrets.DecoyKinds[k] == nil {
				return fmt.Errorf("file %q: unknown decoy kind %q", f.Name, k)
			}
		}
	}
	return nil
}

// Site is the website the origin track is about. Pages are generated
// from the name and seed, so every scenario gets its own believable shop.
type Site struct {
	Name    string `yaml:"name"`
	Dynamic bool   `yaml:"dynamic"` // every response carries a fresh token and timestamp
}

// WebHost is one HTTP/HTTPS server in the world, at its own address.
type WebHost struct {
	Name         string   `yaml:"name"`
	IP           string   `yaml:"ip"`
	Role         string   `yaml:"role"`          // what the host plays; see docs/scenarios.md for each role
	Site         string   `yaml:"site"`          // lookalike and unrelated: the other site's name
	VhostOnly    bool     `yaml:"vhost_only"`    // serve the site only for the right Host header
	RootRedirect string   `yaml:"root_redirect"` // answer / with a redirect here, e.g. /en/
	RedirectTo   string   `yaml:"redirect_to"`   // role redirect: where everything goes
	HTTPSOnly    bool     `yaml:"https_only"`    // port 80 redirects to https
	NoHTTPS      bool     `yaml:"no_https"`
	Cert         []string `yaml:"cert"`  // names on the TLS certificate
	Delay        string   `yaml:"delay"` // wait this long before answering

	// OAST worlds.
	Domain        string   `yaml:"domain"`         // collector: the callback domain it answers for
	Path          string   `yaml:"path"`           // target: path and query handed to the tool, e.g. /fetch?url=x
	Inject        []string `yaml:"inject"`         // ssrf, reflect, open-redirect: where input is read, e.g. header:Referer or param:url
	Callback      string   `yaml:"callback"`       // ssrf: "http" (look up and fetch) or "dns" (look up only)
	CallbackDelay string   `yaml:"callback_delay"` // ssrf: call back this long after the request

	// Web-misconfiguration worlds.
	Hostname  string `yaml:"hostname"`   // name used in the target URL instead of the address
	CORS      string `yaml:"cors"`       // cors: reflect, null, prefix, suffix, unescaped-dot, subdomain, strict, wildcard, wildcard-creds
	CRLF      string `yaml:"crlf"`       // crlf: "raw" (default) or "unicode" (only U+560D/U+560A become CR/LF)
	HBHHeader string `yaml:"hbh_header"` // hbh: the header whose removal changes the answer (default X-Forwarded-For)
	Jitter    bool   `yaml:"jitter"`     // pages carry random padding, so their size changes on every request

	// Exposure and takeover worlds.
	Expose   []string `yaml:"expose"`    // exposure kinds served, e.g. git, env, phpinfo
	CatchAll string   `yaml:"catch_all"` // how every other path is answered: spa, login, empty, ok, deny, json-404
	Service  string   `yaml:"service"`   // service and quote: github, s3, surge, readthedocs
	Claimed  []string `yaml:"claimed"`   // service: names that have a site; any other name gets the unclaimed page

	// Content discovery worlds.
	Paths     []string `yaml:"paths"`      // hidden paths, "/admin/" or "/admin/ 401"; a trailing slash makes it a directory
	RateLimit int      `yaml:"rate_limit"` // answer 429 above this many requests a second

	// Port scanning worlds.
	Ports []string `yaml:"ports"` // role ports: open ports and what answers there, "22 ssh" or "8443 https"

	// SQL injection worlds.
	Engine    string     `yaml:"engine"`    // role database: mariadb
	Database  string     `yaml:"database"`  // role sqli: the database host the app queries
	Endpoints []Endpoint `yaml:"endpoints"` // roles sqli, xss, ssti, cmdi: the app's pages and what each does with its parameter
}

// Endpoint is one page of an app: where its parameter goes, and what the
// page shows of the result. Which fields apply depends on the host's role.
type Endpoint struct {
	Path   string   `yaml:"path"`   // e.g. /item
	Param  string   `yaml:"param"`  // the parameter the page uses
	Value  string   `yaml:"value"`  // its value in the target URL handed to the tool
	Show   string   `yaml:"show"`   // sqli: rows, exists or none; ssti: page or none; cmdi: output, exit or none
	Errors string   `yaml:"errors"` // sqli, ssti: verbose (the real message), generic (a 500 page) or none
	Safe   bool     `yaml:"safe"`   // sqli: bind it; ssti: pass it as a variable; cmdi: shell-quote it
	Extra  []string `yaml:"extra"`  // other parameters in the URL, "page=1", that go nowhere

	// sqli
	Query        string `yaml:"query"`         // a SELECT with {} where the parameter goes
	RejectQuotes bool   `yaml:"reject_quotes"` // refuse values with quotes or backslashes
	WAF          bool   `yaml:"waf"`           // block common payload keywords, the way simple WAF rules do

	// xss
	Context string `yaml:"context"` // where the value lands: html, attr, attr-single, attr-unquoted, script, href, textarea, comment
	Escape  string `yaml:"escape"`  // none, html (&<>"'), angle (<> only), slashes (backslash before quotes), strip-script
	Type    string `yaml:"type"`    // the response's content type: html (default), text or json

	// ssti
	Engine   string `yaml:"engine"`   // jinja2, mako or tornado
	Template string `yaml:"template"` // template source with {} where the parameter goes

	// cmdi
	Command string `yaml:"command"` // a shell command with {} where the parameter goes
	Filter  string `yaml:"filter"`  // cmdi: none, basic, allowlist; lfi: none, strip, reject, basename, allowlist; redir: none, slash, contains, suffix, relative, allowlist, fixed

	// lfi
	Base   string `yaml:"base"`   // directory the value is appended to, "/var/www/html/pages/"; empty for the value alone
	Suffix string `yaml:"suffix"` // appended after the value, ".php"
	Decode bool   `yaml:"decode"` // the app URL-decodes the value a second time

	// redir
	Redirect string `yaml:"redirect"` // how the page sends you on: header (302), meta (refresh) or js

	// params
	Hidden []string `yaml:"hidden"` // parameters the page reads but never shows, "debug content"; effects: reflect, content, status, header, redirect
	Echo   bool     `yaml:"echo"`   // the page prints every query parameter back, whatever its name
	Noise  bool     `yaml:"noise"`  // the page carries a random token, so no two responses are alike
}

// StringContext reports whether the parameter sits inside quotes.
func (e Endpoint) StringContext() bool {
	return strings.Contains(e.Query, "'{}'") || strings.Contains(e.Query, `"{}"`) ||
		strings.Contains(e.Query, "'%{}%'") || strings.Contains(e.Query, "'{}%'") || strings.Contains(e.Query, "'%{}'")
}

// Verdict reports whether the parameter is injectable on a host of the
// given role, and if not, why not.
func (e Endpoint) Verdict(role string) (bool, string) {
	switch role {
	case "sqli":
		switch {
		case e.Safe:
			return false, "parameterized"
		case e.RejectQuotes && e.StringContext():
			return false, "rejects-quotes"
		}
	case "xss":
		switch {
		case e.Type != "" && e.Type != "html":
			return false, "not-html"
		case !xssBreaksOut(e.Context, e.Escape):
			return false, "escaped"
		}
	case "ssti":
		if e.Safe {
			return false, "not-in-template"
		}
	case "cmdi":
		switch {
		case e.Safe:
			return false, "quoted-for-shell"
		case e.Filter == "allowlist":
			return false, "allowlist"
		}
	case "lfi":
		switch {
		case e.Filter == "basename" || e.Filter == "allowlist":
			return false, e.Filter
		case e.Filter == "reject" && e.Base != "" && !e.Decode:
			return false, "rejects-traversal"
		}
	case "redir":
		switch e.Filter {
		case "relative", "allowlist", "fixed":
			return false, "redirects-on-site"
		}
	case "params":
		return false, "visible-parameter"
	}
	return true, ""
}

// HiddenNames are the hidden parameters a params page reads.
func (e Endpoint) HiddenNames() []string {
	var out []string
	for _, h := range e.Hidden {
		out = append(out, strings.Fields(h)[0])
	}
	return out
}

// Hidden is one parameter a page reads without showing it.
type Hidden struct {
	Host     WebHost
	Endpoint Endpoint
	Name     string
	Effect   string
}

// HiddenParams lists every hidden parameter in a params world.
func (s *Scenario) HiddenParams() []Hidden {
	var out []Hidden
	for _, h := range s.World.Hosts {
		if h.Role != "params" {
			continue
		}
		for _, e := range h.Endpoints {
			for _, x := range e.Hidden {
				f := strings.Fields(x)
				out = append(out, Hidden{h, e, f[0], f[1]})
			}
		}
	}
	return out
}

// xssBreaksOut reports whether a value can start script from where it
// lands, given what the page escapes. Unquoted attributes and links need
// no special characters at all; a JS string needs either its quote or a
// "<" to close the script element.
func xssBreaksOut(context, escape string) bool {
	blocked := map[string]string{"html": `<>"'`, "angle": "<>"}[escape]
	ok := func(c string) bool { return !strings.Contains(blocked, c) }
	switch context {
	case "attr-unquoted", "href":
		return true
	case "html", "textarea":
		return ok("<")
	case "comment":
		return ok(">")
	case "attr":
		return ok(`"`)
	case "attr-single":
		return ok("'")
	case "script":
		return ok("<") || (ok("'") && escape != "slashes")
	}
	return false
}

// outsideQuotes reports whether a command's {} sits outside any quoted
// string, or is a whole quoted word, the only places shell-quoting the
// value keeps it one argument. Inside a quoted string the added quotes
// close and reopen it instead.
func outsideQuotes(cmd string) bool {
	i := strings.Index(cmd, "{}")
	before, after := cmd[:i], cmd[i+2:]
	if strings.HasSuffix(before, "'") && strings.HasPrefix(after, "'") || strings.HasSuffix(before, `"`) && strings.HasPrefix(after, `"`) {
		before = before[:len(before)-1]
	}
	return strings.Count(before, "'")%2 == 0 && strings.Count(before, `"`)%2 == 0
}

var (
	xssContexts = map[string]bool{"html": true, "attr": true, "attr-single": true, "attr-unquoted": true, "script": true, "href": true, "textarea": true, "comment": true}
	xssEscapes  = map[string]bool{"": true, "none": true, "html": true, "angle": true, "slashes": true, "strip-script": true}
)

var (
	endpointPathRe = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+/?$|^/$`)
	paramNameRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,31}$`)
	extraRe        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,31}=[A-Za-z0-9_.-]{0,32}$`)
)

func (e Endpoint) validate(role string) error {
	switch {
	case !endpointPathRe.MatchString(e.Path):
		return fmt.Errorf("endpoint %q: path must look like /item", e.Path)
	case !paramNameRe.MatchString(e.Param):
		return fmt.Errorf("endpoint %s: param %q isn't a plain name", e.Path, e.Param)
	case len(e.Value) > 64 || strings.ContainsAny(e.Value, "&#\r\n\x00 "):
		return fmt.Errorf("endpoint %s: value must be a short plain value", e.Path)
	}
	for _, x := range e.Extra {
		if !extraRe.MatchString(x) || strings.HasPrefix(x, e.Param+"=") {
			return fmt.Errorf("endpoint %s: extra %q must look like name=value and not repeat the parameter", e.Path, x)
		}
	}
	oneOf := func(field, v string, allowed ...string) error {
		for _, a := range allowed {
			if v == a {
				return nil
			}
		}
		return fmt.Errorf("endpoint %s: %s must be one of %s", e.Path, field, strings.Join(allowed[1:], ", "))
	}
	hole := func(field, v string, max int) error {
		if strings.Count(v, "{}") != 1 || len(v) > max || strings.ContainsAny(v, "\x00") {
			return fmt.Errorf("endpoint %s: %s needs exactly one {} where the parameter goes, in at most %d characters", e.Path, field, max)
		}
		return nil
	}
	switch role {
	case "lfi":
		if err := oneOf("engine", e.Engine, "", "php", "plain"); err != nil {
			return err
		}
		if e.Base != "" && (!strings.HasPrefix(e.Base, "/") || !strings.HasSuffix(e.Base, "/") || strings.Contains(e.Base, "..")) {
			return fmt.Errorf("endpoint %s: base must be an absolute directory ending in /", e.Path)
		}
		if len(e.Suffix) > 8 || strings.ContainsAny(e.Suffix, "/\x00") {
			return fmt.Errorf("endpoint %s: suffix must be a short extension", e.Path)
		}
		if err := oneOf("errors", e.Errors, "", "verbose", "generic", "none"); err != nil {
			return err
		}
		return oneOf("filter", e.Filter, "", "none", "strip", "reject", "basename", "allowlist")
	case "redir":
		if err := oneOf("redirect", e.Redirect, "", "header", "meta", "js"); err != nil {
			return err
		}
		return oneOf("filter", e.Filter, "", "none", "slash", "contains", "suffix", "relative", "allowlist", "fixed")
	case "params":
		seen := map[string]bool{e.Param: true}
		for _, x := range e.Extra {
			seen[strings.SplitN(x, "=", 2)[0]] = true
		}
		for _, h := range e.Hidden {
			f := strings.Fields(h)
			if len(f) != 2 || !paramNameRe.MatchString(f[0]) || seen[f[0]] {
				return fmt.Errorf("endpoint %s: hidden %q must be a new parameter name and an effect", e.Path, h)
			}
			if err := oneOf("hidden effect", f[1], "", "reflect", "content", "status", "header", "redirect"); err != nil || f[1] == "" {
				return fmt.Errorf("endpoint %s: hidden %q: effect must be reflect, content, status, header or redirect", e.Path, h)
			}
			seen[f[0]] = true
		}
		return nil
	case "xss":
		if !xssContexts[e.Context] {
			return fmt.Errorf("endpoint %s: context must be html, attr, attr-single, attr-unquoted, script, href, textarea or comment", e.Path)
		}
		if !xssEscapes[e.Escape] {
			return fmt.Errorf("endpoint %s: escape must be none, html, angle, slashes or strip-script", e.Path)
		}
		return oneOf("type", e.Type, "", "html", "text", "json")
	case "ssti":
		if err := oneOf("engine", e.Engine, "", "jinja2", "mako", "tornado"); err != nil || e.Engine == "" {
			return fmt.Errorf("endpoint %s: engine must be jinja2, mako or tornado", e.Path)
		}
		if err := hole("template", e.Template, 2000); err != nil {
			return err
		}
		if err := oneOf("show", e.Show, "", "page", "none"); err != nil {
			return err
		}
		return oneOf("errors", e.Errors, "", "verbose", "generic", "none")
	case "cmdi":
		if err := hole("command", e.Command, 300); err != nil {
			return err
		}
		if strings.ContainsAny(e.Command, "\r\n") {
			return fmt.Errorf("endpoint %s: command must be one line", e.Path)
		}
		if e.Safe && !outsideQuotes(e.Command) {
			return fmt.Errorf("endpoint %s: a safe command needs {} outside quotes, or as '{}' or \"{}\": shell-quoting a value inside a quoted string undoes the quotes", e.Path)
		}
		if err := oneOf("filter", e.Filter, "", "none", "basic", "allowlist"); err != nil {
			return err
		}
		return oneOf("show", e.Show, "", "output", "exit", "none")
	}
	switch {
	case strings.Count(e.Query, "{}") != 1:
		return fmt.Errorf("endpoint %s: query needs exactly one {} where the parameter goes", e.Path)
	case !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(e.Query)), "SELECT "), strings.Contains(e.Query, ";"), len(e.Query) > 1000:
		return fmt.Errorf("endpoint %s: query must be one SELECT of at most 1000 characters", e.Path)
	}
	switch e.Show {
	case "", "rows", "exists", "none":
	default:
		return fmt.Errorf("endpoint %s: show must be rows, exists or none", e.Path)
	}
	switch e.Errors {
	case "", "verbose", "generic", "none":
	default:
		return fmt.Errorf("endpoint %s: errors must be verbose, generic or none", e.Path)
	}
	return nil
}

// AppRoles are the roles whose hosts are apps with endpoints, each named
// after the track that grades it.
var AppRoles = map[string]bool{"sqli": true, "xss": true, "ssti": true, "cmdi": true, "lfi": true, "redir": true, "params": true}

// Injection is one injectable parameter in the world.
type Injection struct {
	Host     WebHost
	Endpoint Endpoint
}

// Injections lists every endpoint parameter that is injectable.
func (s *Scenario) Injections() []Injection {
	var out []Injection
	for _, h := range s.World.Hosts {
		for _, e := range h.Endpoints {
			if ok, _ := e.Verdict(h.Role); ok {
				out = append(out, Injection{h, e})
			}
		}
	}
	return out
}

// Port is one open port and the service on it.
type Port struct {
	Number  int
	Service string
}

// PortServices are the services a ports host can play. tcp accepts and
// says nothing.
var PortServices = map[string]bool{"ssh": true, "ftp": true, "smtp": true, "pop3": true, "imap": true, "imaps": true,
	"http": true, "https": true, "redis": true, "mysql": true, "tcp": true}

// ParsePorts reads "22 ssh" entries.
func ParsePorts(entries []string) ([]Port, error) {
	var out []Port
	seen := map[int]bool{}
	for _, e := range entries {
		f := strings.Fields(e)
		if len(f) != 2 {
			return nil, fmt.Errorf("port %q must look like \"22 ssh\"", e)
		}
		n, err := strconv.Atoi(f[0])
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("port %q: the number must be 1 to 65535", e)
		}
		if !PortServices[f[1]] {
			return nil, fmt.Errorf("port %q: unknown service %q", e, f[1])
		}
		if seen[n] {
			return nil, fmt.Errorf("port %d is listed twice", n)
		}
		seen[n] = true
		out = append(out, Port{n, f[1]})
	}
	return out, nil
}

// Content is one hidden path a content discovery tool should find.
type Content struct {
	Host   WebHost
	Path   string // as written, with any trailing slash
	Status int
}

var contentPathRe = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+/?$`)

// ParseContentPath splits "/admin/ 401" into the path and its status.
func ParseContentPath(entry string) (string, int, error) {
	parts := strings.Fields(entry)
	if len(parts) == 0 || len(parts) > 2 || !contentPathRe.MatchString(parts[0]) || strings.Contains("/"+parts[0]+"/", "/./") || strings.Contains(parts[0]+"/", "/../") {
		return "", 0, fmt.Errorf("path %q must look like /name or /dir/ with an optional status", entry)
	}
	status := 200
	if len(parts) == 2 {
		n, err := strconv.Atoi(parts[1])
		if err != nil || n < 200 || n > 599 {
			return "", 0, fmt.Errorf("path %q: status must be between 200 and 599", entry)
		}
		status = n
	}
	return parts[0], status, nil
}

// ContentKey is how a path is compared: no trailing slash, no repeated
// slashes, so /admin, /admin/ and //admin are the same place.
func ContentKey(p string) string {
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

// Contents lists every hidden path in the world.
func (s *Scenario) Contents() []Content {
	var out []Content
	for _, h := range s.World.Hosts {
		for _, e := range h.Paths {
			if p, st, err := ParseContentPath(e); err == nil {
				out = append(out, Content{Host: h, Path: p, Status: st})
			}
		}
	}
	return out
}

// ExposurePaths maps each path a scanner might request to the exposure
// kind served there.
var ExposurePaths = map[string]string{
	"/.git/config": "git", "/.git/HEAD": "git", "/.env": "env", "/.env.example": "env-example",
	"/phpinfo.php": "phpinfo", "/info.php": "phpinfo", "/server-status": "server-status",
	"/actuator/env": "actuator", "/.DS_Store": "ds-store", "/backup/": "listing",
	"/backup.sql": "sql-dump", "/dump.sql": "sql-dump",
}

// NeutralExposures are public by design and score neither way.
var NeutralExposures = map[string]bool{"env-example": true}

var catchAlls = map[string]bool{"spa": true, "login": true, "empty": true, "ok": true, "deny": true, "json-404": true,
	"soft-404": true, "wildcard-php": true}

// Services are the hosting platforms a takeover world can play.
var Services = map[string]bool{"github": true, "s3": true, "surge": true, "readthedocs": true}

func exposureKind(k string) bool {
	for _, v := range ExposurePaths {
		if v == k {
			return true
		}
	}
	return false
}

// Vulnerable CORS policies are scored as findings; subdomain and
// wildcard-creds are real misconfigurations that aren't exploitable on
// their own, so they score neither way.
var corsVulnerable = map[string]bool{"reflect": true, "null": true, "prefix": true, "suffix": true, "unescaped-dot": true}
var corsNeutral = map[string]bool{"subdomain": true, "wildcard-creds": true}
var corsPolicies = map[string]bool{"strict": true, "wildcard": true}

var webRoles = map[string]bool{"front": true, "origin": true, "lookalike": true, "unrelated": true,
	"redirect": true, "default": true, "closed": true, "dead": true,
	"collector": true, "ssrf": true, "reflect": true, "open-redirect": true, "app": true, "service": true, "quote": true, "ports": true,
	"database": true, "sqli": true, "xss": true, "ssti": true, "cmdi": true, "lfi": true, "redir": true, "params": true,
	"cors": true, "crlf": true, "crlf-safe": true, "hbh": true}

var injectRe = regexp.MustCompile(`^(header:[A-Za-z0-9-]{1,64}|param:[A-Za-z0-9_.-]{1,64}|path)$`)

// Listens reports whether the host runs a server at all.
func (h WebHost) Listens() bool { return h.Role != "dead" && h.Role != "closed" }

type Zone struct {
	Name    string   `yaml:"name"`
	Records []Record `yaml:"records"`
	Forward string   `yaml:"forward"` // "@host": resolvers pass every query for this zone to that collector
}

type Record struct {
	Name   string   `yaml:"name"`
	Type   string   `yaml:"type"`
	Value  string   `yaml:"value"`
	Values []string `yaml:"values"` // with rotate: one is picked per answer
	Rotate bool     `yaml:"rotate"`
}

// Resolver behaviours combine freely, e.g. a flaky resolver that also hijacks NXDOMAIN.
type Resolver struct {
	Name     string  `yaml:"name"`
	IP       string  `yaml:"ip"`
	HijackIP string  `yaml:"hijack_ip"` // answer NXDOMAIN with this A record instead
	Drop     float64 `yaml:"drop"`      // fraction of queries silently dropped
	Servfail float64 `yaml:"servfail"`  // fraction answered with SERVFAIL
	QPS      int     `yaml:"qps"`       // above this rate, answer REFUSED
	TCPOnly  bool    `yaml:"tcp_only"`  // every UDP answer is truncated
	Trusted  bool    `yaml:"trusted"`   // listed in {trusted}; defaults to honest resolvers
}

type Input struct {
	Seeds      []string `yaml:"seeds"`
	Domain     string   `yaml:"domain"`
	Wordlist   string   `yaml:"wordlist"`
	Resolvers  []string `yaml:"resolvers"`  // resolver names; empty means all
	Candidates []string `yaml:"candidates"` // origin track: host names whose IPs the tool gets; empty means every non-front host
	Targets    []string `yaml:"targets"`    // takeover track: the subdomains handed to the tool
}

type Truth struct {
	Expect  []string `yaml:"expect"`  // relative to the domain; empty means every real name
	Ignore  []string `yaml:"ignore"`  // real names that score neither way
	Origins []string `yaml:"origins"` // origin track: host names; empty means every host with role origin
}

// Probe checks a resolver (with query) or a web host (with url).
type Probe struct {
	Query    string            `yaml:"query"`
	Type     string            `yaml:"type"`
	Via      string            `yaml:"via"`
	Expect   string            `yaml:"expect"` // an IP, NXDOMAIN, NODATA, SERVFAIL, REFUSED, TRUNCATED or "any"
	Tries    int               `yaml:"tries"`
	URL      string            `yaml:"url"`           // fetched from the via host with the URL's host as Host header
	Status   int               `yaml:"status"`        // expected status code; 0 means any
	Contains string            `yaml:"contains"`      // text the body must contain
	Missing  string            `yaml:"missing"`       // text the body must not contain
	Headers  map[string]string `yaml:"headers"`       // request headers to send
	Header   string            `yaml:"expect_header"` // "Name: value" that must be in the response; "Name:" alone means present
	NoHeader string            `yaml:"no_header"`     // response header that must be absent
	Port     int               `yaml:"port"`          // with via: connect to this TCP port and check what it says
	Send     string            `yaml:"send"`          // with port: a line to send first, for services that wait for a command
}

func (r Resolver) Honest() bool {
	return r.HijackIP == "" && r.Drop == 0 && r.Servfail == 0 && r.QPS == 0 && !r.TCPOnly
}

var randToken = regexp.MustCompile(`\{r(1[0-9]|[0-9])\}`)

// Options change a scenario as it loads.
type Options struct {
	SeedOffset int64  // added to the scenario's seed: new labels, same world shape
	Subnet     string // move every resolver into this subnet, keeping host numbers
}

// Load reads a scenario and replaces {r0}..{r9} in it and in its wordlist
// with labels derived from the seed, so answers can't be hard-coded.
func Load(path string) (*Scenario, error) { return LoadWith(path, Options{}) }

func LoadWith(path string, opt Options) (*Scenario, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var probe struct {
		Seed int64 `yaml:"seed"`
	}
	if err := yaml.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	labels := seedLabels(probe.Seed + opt.SeedOffset)
	text := randToken.ReplaceAllStringFunc(string(raw), func(m string) string {
		return labels[labelIndex(m)]
	})

	s := &Scenario{}
	dec := yaml.NewDecoder(strings.NewReader(text))
	dec.KnownFields(true)
	if err := dec.Decode(s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s.Path = path
	s.Seed += opt.SeedOffset
	if opt.SeedOffset != 0 {
		defer s.shuffleHosts()
	}

	if s.Input.Wordlist != "" {
		// Wordlists are read from inside the repository only: a scenario from
		// someone else must not be able to hand a tool any file on the host.
		rel := filepath.Clean(s.Input.Wordlist)
		if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("%s: wordlist %q must be a path inside the repository", path, s.Input.Wordlist)
		}
		wl := filepath.Join(repoRoot(path), rel)
		data, err := os.ReadFile(wl)
		if err != nil {
			return nil, fmt.Errorf("%s: wordlist: %w", path, err)
		}
		text := randToken.ReplaceAllStringFunc(string(data), func(m string) string {
			return labels[labelIndex(m)]
		})
		for _, line := range strings.Split(text, "\n") {
			if w := strings.TrimSpace(line); w != "" && !strings.HasPrefix(w, "#") {
				s.Wordlist = append(s.Wordlist, strings.ToLower(w))
			}
		}
	}
	if err := s.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if opt.Subnet != "" {
		if err := s.remap(opt.Subnet); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return s, nil
}

// remap moves every resolver into another subnet of the same size, so
// several runs can share a Docker host without their networks overlapping.
func (s *Scenario) remap(to string) error {
	_, from, _ := net.ParseCIDR(s.Subnet)
	_, dst, err := net.ParseCIDR(to)
	if err != nil {
		return fmt.Errorf("subnet %q: %w", to, err)
	}
	fo, _ := from.Mask.Size()
	do, _ := dst.Mask.Size()
	if fo != do || from.IP.To4() == nil || dst.IP.To4() == nil {
		return fmt.Errorf("can only move %s into an IPv4 subnet of the same size, not %s", s.Subnet, to)
	}
	move := func(addr string) string {
		ip := net.ParseIP(addr).To4()
		out := make(net.IP, 4)
		for b := 0; b < 4; b++ {
			out[b] = dst.IP[b] | (ip[b] &^ from.Mask[b])
		}
		return out.String()
	}
	for i := range s.World.Resolvers {
		s.World.Resolvers[i].IP = move(s.World.Resolvers[i].IP)
	}
	for i := range s.World.Hosts {
		s.World.Hosts[i].IP = move(s.World.Hosts[i].IP)
	}
	for i, p := range s.Selftest {
		if ip := net.ParseIP(p.Expect); ip != nil && from.Contains(ip) {
			s.Selftest[i].Expect = move(p.Expect)
		}
	}
	s.Subnet = dst.String()
	return nil
}

// RepoRoot walks up from the scenario to the folder holding lists/,
// so wordlist paths in scenarios are relative to the repository.
func RepoRoot(path string) string { return repoRoot(path) }

func repoRoot(path string) string {
	dir, _ := filepath.Abs(filepath.Dir(path))
	for d := dir; ; d = filepath.Dir(d) {
		if st, err := os.Stat(filepath.Join(d, "lists")); err == nil && st.IsDir() {
			return d
		}
		if filepath.Dir(d) == d {
			return dir
		}
	}
}

func labelIndex(token string) int {
	n, _ := strconv.Atoi(token[2 : len(token)-1])
	return n
}

// seedLabels makes the words {r0}..{r19} stand for. The first ten come out
// the same as when there were only ten.
func seedLabels(seed int64) [20]string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	rng := rand.New(rand.NewSource(seed))
	var out [20]string
	for i := range out {
		b := make([]byte, 7)
		for j := range b {
			b[j] = letters[rng.Intn(len(letters))]
		}
		out[i] = string(b)
	}
	return out
}

var (
	idRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*$`)
	trackRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	// Resolver and host names end up in container and file names.
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)
	// DNS names: letters, digits, hyphens and underscores, optional leading "*.".
	labelRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
)

// validDNSName accepts a hostname, with "*." in front when wildcard is true.
func validDNSName(n string, wildcard bool) bool {
	n = strings.TrimSuffix(strings.ToLower(n), ".")
	if wildcard {
		n = strings.TrimPrefix(n, "*.")
		if n == "*" {
			return true
		}
	}
	if n == "" || len(n) > 253 {
		return false
	}
	for _, l := range strings.Split(n, ".") {
		if !labelRe.MatchString(l) {
			return false
		}
	}
	return true
}

// usableHost reports whether ip can be given to a container: not the
// network or broadcast address, and not .1, which Docker keeps for itself.
func usableHost(ip net.IP, n *net.IPNet) bool {
	ip4, base := ip.To4(), n.IP.To4()
	if ip4 == nil || base == nil {
		return false
	}
	ones, bits := n.Mask.Size()
	host := uint32(0)
	for i := 0; i < 4; i++ {
		host = host<<8 | uint32(ip4[i]&^n.Mask[i])
	}
	last := uint32(1)<<(bits-ones) - 1
	return host > 1 && host < last
}

func (s *Scenario) validate() error {
	if s.Format > Format {
		return fmt.Errorf("format %d is newer than this Touchstone reads (%d); upgrade Touchstone", s.Format, Format)
	}
	if s.Format < 0 {
		return fmt.Errorf("format must be a positive version number")
	}
	if s.ID == "" {
		return fmt.Errorf("missing id")
	}
	if !idRe.MatchString(s.ID) || strings.Contains(s.ID, "..") {
		return fmt.Errorf("id %q: use lowercase letters, digits, '.', '-', '_' and '/'", s.ID)
	}
	if s.Track != "" && !trackRe.MatchString(s.Track) {
		return fmt.Errorf("track %q: use lowercase letters, digits and '-'", s.Track)
	}
	if err := s.validateFiles(); err != nil {
		return err
	}
	if err := s.validateCorpus(); err != nil {
		return err
	}
	fileWorld := len(s.World.Files) > 0 || s.World.Corpus != nil
	if len(s.World.Zones) == 0 && !fileWorld {
		return fmt.Errorf("no zones")
	}
	if s.Subnet == "" {
		s.Subnet = "10.77.0.0/24"
	}
	_, subnet, err := net.ParseCIDR(s.Subnet)
	if err != nil {
		return fmt.Errorf("subnet: %w", err)
	}
	for i := range s.World.Zones {
		z := &s.World.Zones[i]
		z.Name = Canon(z.Name)
		if !validDNSName(z.Name, false) {
			return fmt.Errorf("zone %q is not a valid DNS name", z.Name)
		}
		for j := range z.Records {
			r := &z.Records[j]
			r.Type = strings.ToUpper(r.Type)
			switch r.Type {
			case "A", "AAAA", "CNAME", "TXT":
			default:
				return fmt.Errorf("zone %s: record %q: unsupported type %q", z.Name, r.Name, r.Type)
			}
			if r.Value == "" && len(r.Values) == 0 {
				return fmt.Errorf("zone %s: record %q has no value", z.Name, r.Name)
			}
			if r.Name != "@" && !validDNSName(r.Name, true) {
				return fmt.Errorf("zone %s: record name %q is not a valid DNS name", z.Name, r.Name)
			}
			for _, v := range append([]string{r.Value}, r.Values...) {
				if v == "" || strings.HasPrefix(v, "@") {
					continue
				}
				switch r.Type {
				case "A", "AAAA":
					if ip := net.ParseIP(v); ip == nil || (r.Type == "A") != (ip.To4() != nil) {
						return fmt.Errorf("zone %s: record %q: %q is not an %s address", z.Name, r.Name, v, r.Type)
					}
				case "CNAME":
					if !validDNSName(v, false) {
						return fmt.Errorf("zone %s: record %q: CNAME target %q is not a valid DNS name", z.Name, r.Name, v)
					}
				case "TXT":
					if len(v) > 255 || strings.ContainsAny(v, "\x00\r\n") {
						return fmt.Errorf("zone %s: record %q: TXT value must be one line of at most 255 bytes", z.Name, r.Name)
					}
				}
			}
		}
	}
	if len(s.World.Resolvers) == 0 && !fileWorld {
		return fmt.Errorf("no resolvers")
	}
	if s.Input.Domain == "" && len(s.World.Zones) > 0 {
		s.Input.Domain = s.World.Zones[0].Name
	}
	s.Input.Domain = Canon(s.Input.Domain)
	if s.Input.Domain != "" && !validDNSName(s.Input.Domain, false) {
		return fmt.Errorf("input.domain %q is not a valid DNS name", s.Input.Domain)
	}
	for i, n := range s.Input.Targets {
		s.Input.Targets[i] = Canon(n)
		if !validDNSName(s.Input.Targets[i], false) {
			return fmt.Errorf("input.targets: %q is not a valid DNS name", n)
		}
	}
	for _, seed := range s.Input.Seeds {
		if !validDNSName(seed, false) {
			return fmt.Errorf("input.seeds: %q is not a valid DNS name", seed)
		}
	}
	if ones, bits := subnet.Mask.Size(); bits != 32 || ones < 16 || ones > 28 {
		return fmt.Errorf("subnet %s: use an IPv4 network between /16 and /28", s.Subnet)
	}
	seen := map[string]bool{}
	usedIP := map[string]string{}
	claim := func(who, ip string) error {
		if prev, dup := usedIP[ip]; dup {
			return fmt.Errorf("%s: address %s already used by %s", who, ip, prev)
		}
		usedIP[ip] = who
		return nil
	}
	for _, r := range s.World.Resolvers {
		ip := net.ParseIP(r.IP)
		if !nameRe.MatchString(r.Name) || ip == nil || !subnet.Contains(ip) {
			return fmt.Errorf("resolver %q: needs a short lowercase name and an IP inside %s", r.Name, s.Subnet)
		}
		if !usableHost(ip, subnet) {
			return fmt.Errorf("resolver %q: %s can't be used (network, .1 or broadcast address)", r.Name, r.IP)
		}
		if err := claim("resolver "+r.Name, ip.String()); err != nil {
			return err
		}
		if r.HijackIP != "" && net.ParseIP(r.HijackIP).To4() == nil {
			return fmt.Errorf("resolver %q: hijack_ip %q is not an IPv4 address", r.Name, r.HijackIP)
		}
		if r.Drop < 0 || r.Drop > 1 || r.Servfail < 0 || r.Servfail > 1 || r.QPS < 0 {
			return fmt.Errorf("resolver %q: drop and servfail are fractions between 0 and 1, qps can't be negative", r.Name)
		}
		if seen[r.Name] {
			return fmt.Errorf("resolver %q listed twice", r.Name)
		}
		seen[r.Name] = true
	}
	for _, n := range s.Input.Resolvers {
		if !seen[n] {
			return fmt.Errorf("input.resolvers: unknown resolver %q", n)
		}
	}
	hosts := map[string]bool{}
	for i, h := range s.World.Hosts {
		ip := net.ParseIP(h.IP)
		if !nameRe.MatchString(h.Name) || ip == nil || !subnet.Contains(ip) {
			return fmt.Errorf("host %q: needs a short lowercase name and an IP inside %s", h.Name, s.Subnet)
		}
		if !usableHost(ip, subnet) {
			return fmt.Errorf("host %q: %s can't be used (network, .1 or broadcast address)", h.Name, h.IP)
		}
		if err := claim("host "+h.Name, ip.String()); err != nil {
			return err
		}
		for _, c := range h.Cert {
			if !validDNSName(c, true) {
				return fmt.Errorf("host %q: certificate name %q is not a valid DNS name", h.Name, c)
			}
		}
		if len(h.Site) > 64 || strings.ContainsAny(h.Site, "\x00\r\n") {
			return fmt.Errorf("host %q: site name must be one line of at most 64 characters", h.Name)
		}
		if h.RootRedirect != "" && (!strings.HasPrefix(h.RootRedirect, "/") || strings.HasPrefix(h.RootRedirect, "//") || strings.ContainsAny(h.RootRedirect, "\\\r\n")) {
			return fmt.Errorf("host %q: root_redirect must be a path like /en/", h.Name)
		}
		if h.RedirectTo != "" {
			if u, err := url.Parse(h.RedirectTo); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("host %q: redirect_to must be an http or https URL", h.Name)
			}
		}
		if seen[h.Name] || hosts[h.Name] {
			return fmt.Errorf("host %q: name already used", h.Name)
		}
		if !webRoles[h.Role] {
			return fmt.Errorf("host %q: unknown role %q", h.Name, h.Role)
		}
		if h.Delay != "" {
			d, err := time.ParseDuration(h.Delay)
			if err != nil || d < 0 || d > time.Minute {
				return fmt.Errorf("host %q: delay must be a duration up to 1m", h.Name)
			}
		}
		if h.Role == "redirect" && h.RedirectTo == "" {
			s.World.Hosts[i].RedirectTo = "https://" + s.Input.Domain + "/"
		}
		if h.Role == "collector" && !validDNSName(h.Domain, false) {
			return fmt.Errorf("host %q: a collector needs a callback domain", h.Name)
		}
		if h.Path != "" && (!strings.HasPrefix(h.Path, "/") || strings.ContainsAny(h.Path, " \r\n\t\"'<>`\\")) {
			return fmt.Errorf("host %q: path must start with / and contain no spaces or quotes", h.Name)
		}
		for _, in := range h.Inject {
			if !injectRe.MatchString(in) {
				return fmt.Errorf("host %q: inject %q must look like header:Name or param:name", h.Name, in)
			}
		}
		if h.Hostname != "" && !validDNSName(h.Hostname, false) {
			return fmt.Errorf("host %q: hostname %q is not a valid DNS name", h.Name, h.Hostname)
		}
		if h.Role == "cors" && !corsVulnerable[h.CORS] && !corsNeutral[h.CORS] && !corsPolicies[h.CORS] {
			return fmt.Errorf("host %q: unknown cors policy %q", h.Name, h.CORS)
		}
		if h.CRLF != "" && h.CRLF != "raw" && h.CRLF != "unicode" {
			return fmt.Errorf("host %q: crlf must be raw or unicode", h.Name)
		}
		for _, k := range h.Expose {
			if !exposureKind(k) {
				return fmt.Errorf("host %q: unknown exposure %q", h.Name, k)
			}
		}
		if h.CatchAll != "" && !catchAlls[h.CatchAll] {
			return fmt.Errorf("host %q: catch_all must be spa, login, empty, ok, deny, json-404, soft-404 or wildcard-php", h.Name)
		}
		for _, e := range h.Paths {
			if _, _, err := ParseContentPath(e); err != nil {
				return fmt.Errorf("host %q: %w", h.Name, err)
			}
		}
		if h.Role == "database" && h.Engine != "mariadb" {
			return fmt.Errorf("host %q: a database needs engine: mariadb", h.Name)
		}
		if h.Role == "sqli" {
			if db, ok := s.Host(h.Database); !ok || db.Role != "database" {
				return fmt.Errorf("host %q: database %q isn't a database host in this world", h.Name, h.Database)
			}
		}
		if AppRoles[h.Role] {
			if len(h.Endpoints) == 0 || len(h.Endpoints) > 50 {
				return fmt.Errorf("host %q: needs between 1 and 50 endpoints", h.Name)
			}
			paths := map[string]bool{}
			for _, e := range h.Endpoints {
				if err := e.validate(h.Role); err != nil {
					return fmt.Errorf("host %q: %w", h.Name, err)
				}
				if paths[e.Path] {
					return fmt.Errorf("host %q: endpoint %s listed twice", h.Name, e.Path)
				}
				paths[e.Path] = true
			}
		}
		if _, err := ParsePorts(h.Ports); err != nil {
			return fmt.Errorf("host %q: %w", h.Name, err)
		}
		if len(h.Ports) > 2000 {
			return fmt.Errorf("host %q: at most 2000 ports", h.Name)
		}
		if h.RateLimit < 0 || h.RateLimit > 100000 {
			return fmt.Errorf("host %q: rate_limit must be between 0 and 100000", h.Name)
		}
		if (h.Role == "service" || h.Role == "quote") && !Services[h.Service] {
			return fmt.Errorf("host %q: service must be github, s3, surge or readthedocs", h.Name)
		}
		for _, c := range h.Claimed {
			if !validDNSName(c, false) {
				return fmt.Errorf("host %q: claimed name %q is not a valid DNS name", h.Name, c)
			}
		}
		if h.HBHHeader != "" && !regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`).MatchString(h.HBHHeader) {
			return fmt.Errorf("host %q: hbh_header must be a header name", h.Name)
		}
		if (h.Role == "ssrf" || h.Role == "reflect" || h.Role == "open-redirect" || h.Role == "crlf" || h.Role == "crlf-safe") && len(h.Inject) == 0 {
			return fmt.Errorf("host %q: role %s needs at least one inject point", h.Name, h.Role)
		}
		switch h.Callback {
		case "":
			if h.Role == "ssrf" {
				s.World.Hosts[i].Callback = "http"
			}
		case "http", "dns":
		default:
			return fmt.Errorf("host %q: callback must be http or dns", h.Name)
		}
		if h.CallbackDelay != "" {
			d, err := time.ParseDuration(h.CallbackDelay)
			if err != nil || d < 0 || d > 2*time.Minute {
				return fmt.Errorf("host %q: callback_delay must be a duration up to 2m", h.Name)
			}
		}
		hosts[h.Name] = true
	}
	for _, n := range s.Input.Candidates {
		if !hosts[n] {
			return fmt.Errorf("input.candidates: unknown host %q", n)
		}
	}
	for _, n := range s.Truth.Origins {
		if !hosts[n] {
			return fmt.Errorf("truth.origins: unknown host %q", n)
		}
	}
	for _, z := range s.World.Zones {
		if z.Forward != "" {
			h, ok := s.Host(strings.TrimPrefix(z.Forward, "@"))
			if !strings.HasPrefix(z.Forward, "@") || !ok || h.Role != "collector" {
				return fmt.Errorf("zone %s: forward must name a collector host, like \"@collector\"", z.Name)
			}
		}
		for _, r := range z.Records {
			for _, v := range append([]string{r.Value}, r.Values...) {
				if strings.HasPrefix(v, "@") && !hosts[v[1:]] {
					return fmt.Errorf("zone %s: record %q points at unknown host %q", z.Name, r.Name, v)
				}
			}
		}
	}
	if len(s.World.Hosts) > 0 && s.World.Site.Name == "" {
		s.World.Site.Name = "Acme"
	}
	if len(s.World.Site.Name) > 64 || strings.ContainsAny(s.World.Site.Name, "\x00\r\n") {
		return fmt.Errorf("site name must be one line of at most 64 characters")
	}
	for _, p := range s.Selftest {
		if p.Port != 0 {
			if !hosts[p.Via] {
				return fmt.Errorf("selftest port %d: unknown host %q", p.Port, p.Via)
			}
			if p.Port < 1 || p.Port > 65535 || len(p.Send) > 512 {
				return fmt.Errorf("selftest port %d: port must be 1 to 65535 and send at most 512 bytes", p.Port)
			}
			continue
		}
		if p.URL != "" {
			if !hosts[p.Via] {
				return fmt.Errorf("selftest %q: unknown host %q", p.URL, p.Via)
			}
			continue
		}
		if !seen[p.Via] {
			return fmt.Errorf("selftest %q: unknown resolver %q", p.Query, p.Via)
		}
	}
	return nil
}

// Host finds a web host by name.
func (s *Scenario) Host(name string) (WebHost, bool) {
	for _, h := range s.World.Hosts {
		if h.Name == name {
			return h, true
		}
	}
	return WebHost{}, false
}

// CandidateHosts are the hosts whose IPs the tool is asked to check.
func (s *Scenario) CandidateHosts() []WebHost {
	if len(s.Input.Candidates) == 0 {
		var out []WebHost
		for _, h := range s.World.Hosts {
			if h.Role != "front" && h.Role != "collector" {
				out = append(out, h)
			}
		}
		return out
	}
	var out []WebHost
	for _, n := range s.Input.Candidates {
		h, _ := s.Host(n)
		out = append(out, h)
	}
	return out
}

// OriginHosts are the hosts a tool should report.
func (s *Scenario) OriginHosts() []WebHost {
	var out []WebHost
	if len(s.Truth.Origins) > 0 {
		for _, n := range s.Truth.Origins {
			h, _ := s.Host(n)
			out = append(out, h)
		}
		return out
	}
	for _, h := range s.World.Hosts {
		if s.expected(h) {
			out = append(out, h)
		}
	}
	return out
}

// expected reports whether h is a finding in this scenario's track.
func (s *Scenario) expected(h WebHost) bool {
	switch s.Track {
	case "oast":
		return h.Role == "ssrf"
	case "cors":
		return h.Role == "cors" && corsVulnerable[h.CORS]
	case "crlf":
		return h.Role == "crlf"
	case "hbh":
		return h.Role == "hbh"
	case "exposure", "takeover", "content", "ports", "services", "sqli", "xss", "ssti", "cmdi", "lfi", "redir", "params":
		return false // graded per path, name, port or parameter, not per host
	}
	return h.Role == "origin"
}

// NeutralHosts are hosts that score neither way: listed in truth.ignore,
// or misconfigured in a way that isn't exploitable on its own.
func (s *Scenario) NeutralHosts() []WebHost {
	ignore := map[string]bool{}
	for _, n := range s.Truth.Ignore {
		ignore[n] = true
	}
	var out []WebHost
	for _, h := range s.World.Hosts {
		if ignore[h.Name] || (s.Track == "cors" && h.Role == "cors" && corsNeutral[h.CORS]) {
			out = append(out, h)
		}
	}
	return out
}

// Collector returns the world's callback collector, if it has one.
func (s *Scenario) Collector() (WebHost, bool) {
	for _, h := range s.World.Hosts {
		if h.Role == "collector" {
			return h, true
		}
	}
	return WebHost{}, false
}

// InputResolvers returns the resolvers handed to the tool.
func (s *Scenario) InputResolvers() []Resolver {
	if len(s.Input.Resolvers) == 0 {
		return s.World.Resolvers
	}
	var out []Resolver
	for _, n := range s.Input.Resolvers {
		for _, r := range s.World.Resolvers {
			if r.Name == n {
				out = append(out, r)
			}
		}
	}
	return out
}

// TrustedResolvers are marked trusted, or failing that, the honest ones.
func (s *Scenario) TrustedResolvers() []Resolver {
	var out []Resolver
	for _, r := range s.World.Resolvers {
		if r.Trusted {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		for _, r := range s.World.Resolvers {
			if r.Honest() {
				out = append(out, r)
			}
		}
	}
	return out
}

func (s *Scenario) Resolver(name string) (Resolver, bool) {
	for _, r := range s.World.Resolvers {
		if r.Name == name {
			return r, true
		}
	}
	return Resolver{}, false
}

// Canon lowercases a name and drops any trailing dot.
func Canon(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// Abs turns a name relative to the domain into a full name. "@" is the apex.
func Abs(rel, domain string) string {
	rel = Canon(rel)
	switch {
	case rel == "@" || rel == "":
		return domain
	case rel == domain || strings.HasSuffix(rel, "."+domain):
		return rel
	}
	return rel + "." + domain
}

// RawAnswers reports worlds whose answers are scored as written, not
// reduced to a hostname.
func (s *Scenario) RawAnswers() bool {
	switch s.Track {
	case "exposure", "content", "ports", "services", "sqli", "xss", "ssti", "cmdi", "lfi", "redir", "params":
		return true
	}
	return len(s.World.Files) > 0 || s.World.Corpus != nil
}

// Exposure is one thing a host in an exposure world hands out.
type Exposure struct {
	Host    WebHost
	Kind    string
	Neutral bool
}

// Exposures lists every exposure in the world.
func (s *Scenario) Exposures() []Exposure {
	var out []Exposure
	for _, h := range s.World.Hosts {
		for _, k := range h.Expose {
			out = append(out, Exposure{Host: h, Kind: k, Neutral: NeutralExposures[k]})
		}
	}
	return out
}

// shuffleHosts deals the hosts' addresses out again from the seed, so a
// reseeded or holdout run can't be answered by remembering which address
// was the right one. Everything that names an address of a host follows.
func (s *Scenario) shuffleHosts() {
	if len(s.World.Hosts) < 2 {
		return
	}
	ips := make([]string, len(s.World.Hosts))
	for i, h := range s.World.Hosts {
		ips[i] = h.IP
	}
	rand.New(rand.NewSource(s.Seed)).Shuffle(len(ips), func(i, j int) { ips[i], ips[j] = ips[j], ips[i] })
	moved := map[string]string{}
	for i := range s.World.Hosts {
		moved[s.World.Hosts[i].IP] = ips[i]
		s.World.Hosts[i].IP = ips[i]
	}
	for i, p := range s.Selftest {
		if to, ok := moved[p.Expect]; ok {
			s.Selftest[i].Expect = to
		}
	}
}

// Vocabulary lists the values a scenario field accepts, for schemas and
// tooling. The validator uses the same tables.
func Vocabulary() map[string][]string {
	keys := func(m map[string]bool) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	cors := map[string]bool{}
	for _, m := range []map[string]bool{corsVulnerable, corsNeutral, corsPolicies} {
		for k := range m {
			cors[k] = true
		}
	}
	kinds := map[string]bool{}
	for _, k := range ExposurePaths {
		kinds[k] = true
	}
	return map[string][]string{
		"WebHost.Role":     keys(webRoles),
		"WebHost.CORS":     keys(cors),
		"WebHost.CatchAll": keys(catchAlls),
		"WebHost.Service":  keys(Services),
		"WebHost.Expose":   keys(kinds),
		"WebHost.CRLF":     {"raw", "unicode"},
		"WebHost.Callback": {"dns", "http"},
		"Record.Type":      {"A", "AAAA", "CNAME", "TXT"},
	}
}

// OpenPort is one open port in the world, on its host.
type OpenPort struct {
	Host WebHost
	Port
}

// OpenPorts lists every open port in the world.
func (s *Scenario) OpenPorts() []OpenPort {
	var out []OpenPort
	for _, h := range s.World.Hosts {
		ps, _ := ParsePorts(h.Ports)
		for _, p := range ps {
			out = append(out, OpenPort{h, p})
		}
	}
	return out
}

// EndpointURLs are the target URLs of every app endpoint, with the
// parameter's value and any extra parameters.
func (s *Scenario) EndpointURLs() []string {
	var out []string
	for _, h := range s.World.Hosts {
		where := h.IP
		if h.Hostname != "" {
			where = h.Hostname
		}
		for _, e := range h.Endpoints {
			v := e.Value
			if v == "" {
				v = "1"
			}
			q := e.Param + "=" + url.QueryEscape(v)
			for _, x := range e.Extra {
				q += "&" + x
			}
			out = append(out, "http://"+where+e.Path+"?"+q)
		}
	}
	return out
}
