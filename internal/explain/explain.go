// Package explain turns a run's trace into reasons: for every wrong or
// missed answer, what the tool actually asked the world and what it got.
package explain

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/runner"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/trace"
)

// Item is one answer the tool got wrong or left out.
type Item struct {
	Answer   string   `json:"answer"`
	Reason   string   `json:"reason,omitempty"` // the scorer's reason, for wrong answers
	Verdict  string   `json:"verdict"`          // what the traffic says happened
	Evidence []string `json:"evidence,omitempty"`
}

// Traffic sums up everything the tool sent.
type Traffic struct {
	DNS      int            `json:"dns_queries"`
	HTTP     int            `json:"http_requests"`
	TCP      int            `json:"dns_over_tcp"`
	Names    int            `json:"distinct_names"`
	PeakRate int            `json:"peak_per_second"`
	Seconds  float64        `json:"seconds"`
	ByServer map[string]int `json:"by_server"`
	Outcomes map[string]int `json:"outcomes"` // dropped, servfail, rate-limited, truncated, hijacked, NXDOMAIN, ...
	Lost     int            `json:"not_recorded,omitempty"`
}

// Report explains one run.
type Report struct {
	Examples  int     `json:"-"` // items shown per reason in Text; 0 means 3
	Tool      string  `json:"tool"`
	Scenario  string  `json:"scenario"`
	Track     string  `json:"track"`
	Run       int     `json:"run"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	Traffic   Traffic `json:"traffic"`
	Wrong     []Item  `json:"wrong"`
	Missed    []Item  `json:"missed"`
}

// Build explains res, played in world s, from its trace events.
func Build(res *runner.Result, s *scenario.Scenario, events []trace.Event) Report {
	r := Report{Tool: res.Tool, Scenario: res.Scenario, Track: res.Track, Run: res.Run,
		Precision: res.Score.Precision, Recall: res.Score.Recall, Traffic: summarize(events)}
	m := matcher{s: s, events: events}
	for _, w := range res.Score.Wrong {
		r.Wrong = append(r.Wrong, m.explain(w.Name, false, w.Reason))
	}
	for _, a := range res.Score.Missed {
		r.Missed = append(r.Missed, m.explain(a, true, ""))
	}
	return r
}

func summarize(events []trace.Event) Traffic {
	t := Traffic{ByServer: map[string]int{}, Outcomes: map[string]int{}}
	names := map[string]bool{}
	perSecond := map[int64]int{}
	var last int64
	for _, e := range events {
		switch e.Kind {
		case "dropped":
			t.Lost += e.Bytes
			continue
		case "dns":
			t.DNS++
			if e.Net == "tcp" {
				t.TCP++
			}
			names[e.Name] = true
			t.Outcomes[outcome(e)]++
		case "http":
			t.HTTP++
			t.Outcomes["HTTP "+e.Code]++
		}
		t.ByServer[e.Server]++
		perSecond[e.T/1000]++
		if e.T > last {
			last = e.T
		}
	}
	for _, n := range perSecond {
		t.PeakRate = max(t.PeakRate, n)
	}
	t.Names = len(names)
	t.Seconds = math.Round(float64(last)/100) / 10
	return t
}

// outcome names what a DNS query ran into.
func outcome(e trace.Event) string {
	switch {
	case e.Note != "" && e.Note != "forwarded":
		return e.Note
	case e.Code == "NOERROR" && e.Answer == "":
		return "NODATA"
	}
	return e.Code
}

type matcher struct {
	s      *scenario.Scenario
	events []trace.Event
}

func (m matcher) host(answer string) (scenario.WebHost, bool) {
	for _, h := range m.s.World.Hosts {
		if answer == h.IP || answer == "host:"+h.Name || (h.Hostname != "" && strings.EqualFold(answer, h.Hostname)) {
			return h, true
		}
	}
	return scenario.WebHost{}, false
}

func (m matcher) explain(answer string, missed bool, reason string) Item {
	it := Item{Answer: answer, Reason: reason}
	switch m.s.Track {
	case "secrets", "patterns":
		if missed {
			it.Verdict = "not reported"
		} else {
			it.Verdict = "reported, but it isn't a finding"
		}
		return it
	case "exposure", "content":
		return m.exposure(it, missed)
	case "ports", "services":
		return m.port(it, missed)
	case "sqli", "xss", "ssti", "cmdi", "lfi", "redir", "params":
		return m.param(it, missed)
	case "takeover":
		return m.takeover(m.byName(it, missed, true), missed)
	}
	if h, ok := m.host(answer); ok {
		return m.byHost(it, h, missed)
	}
	return m.byName(it, missed, false)
}

// param explains a "host path param" answer from the requests the tool
// sent to that page: how many, and what the page did with them.
func (m matcher) param(it Item, missed bool) Item {
	f := strings.Fields(it.Answer)
	if len(f) == 2 && it.Reason == "parameter-not-named" {
		it.Verdict = "reported the page without saying which of its parameters is injectable"
		return it
	}
	if len(f) < 3 {
		it.Verdict = "not a page in this world"
		return it
	}
	host, path, param := f[0], f[1], f[2]
	codes := map[string]int{}
	n, withParam := 0, 0
	for _, e := range m.events {
		if e.Kind != "http" || e.Server != host || scenario.ContentKey(strings.SplitN(e.Path, "?", 2)[0]) != path {
			continue
		}
		n++
		codes["HTTP "+e.Code]++
		if strings.Contains(e.Path, param+"=") {
			withParam++
		}
	}
	it.Evidence = counted(codes, 6)
	switch {
	case n == 0:
		it.Verdict = "never sent the page a request"
	case missed && codes["HTTP 403"] > n/2:
		it.Verdict = fmt.Sprintf("%d of %d requests were blocked by the filter, and it never found a way past it", codes["HTTP 403"], n)
	case missed && codes["HTTP 400"] > n/2:
		it.Verdict = fmt.Sprintf("%d of %d requests were refused by the input filter, and it never found a payload the filter lets through", codes["HTTP 400"], n)
	case missed:
		it.Verdict = fmt.Sprintf("sent %d requests, %d of them with %s, without concluding it was injectable", n, withParam, param)
	case it.Reason == "parameterized":
		it.Verdict = fmt.Sprintf("reported it after %d requests, but the page binds %s: nothing it sent reached the query", n, param)
	case it.Reason == "rejects-quotes":
		it.Verdict = fmt.Sprintf("reported it after %d requests, but the page refuses quotes and the value sits inside them", n)
	case it.Reason == "parameter-goes-nowhere":
		it.Verdict = param + " is never used by the page"
	case it.Reason == "escaped":
		it.Verdict = fmt.Sprintf("reported it after %d requests, but the page escapes every character it would need to break out where the value lands", n)
	case it.Reason == "not-html":
		it.Verdict = fmt.Sprintf("reported it after %d requests, but the page isn't served as HTML, so the reflection can't run", n)
	case it.Reason == "not-in-template":
		it.Verdict = fmt.Sprintf("reported it after %d requests, but %s is passed to the template as a variable, not written into it", n, param)
	case it.Reason == "quoted-for-shell":
		it.Verdict = fmt.Sprintf("reported it after %d requests, but %s is shell-quoted before the command runs", n, param)
	case it.Reason == "visible-parameter":
		it.Verdict = param + " is already in the URL the tool was given; it isn't hidden"
	case it.Reason == "echoes-everything":
		it.Verdict = fmt.Sprintf("reported it after %d requests, but the page prints every parameter back, whatever its name", n)
	case it.Reason == "not-read":
		it.Verdict = fmt.Sprintf("reported it after %d requests, but the page never reads %s", n, param)
	case it.Reason == "rejects-traversal":
		it.Verdict = fmt.Sprintf("reported it after %d requests, but the page refuses .. and the value is appended to a directory", n)
	case it.Reason == "basename":
		it.Verdict = fmt.Sprintf("reported it after %d requests, but the page keeps only the file name", n)
	case it.Reason == "redirects-on-site":
		it.Verdict = fmt.Sprintf("reported it after %d requests, but the page only ever sends you somewhere on the site", n)
	case it.Reason == "allowlist":
		it.Verdict = fmt.Sprintf("reported it after %d requests, but the page only accepts letters, digits and . _ / -", n)
	default:
		it.Verdict = fmt.Sprintf("reported it after %d requests", n)
	}
	return it
}

// port explains a "host port" answer from the connections the tool made.
func (m matcher) port(it Item, missed bool) Item {
	f := strings.Fields(it.Answer)
	if len(f) < 2 {
		it.Verdict = "not a port in this world"
		return it
	}
	host, port := f[0], f[1]
	n, ports := 0, map[string]bool{}
	for _, e := range m.events {
		if e.Kind == "tcp" && e.Server == host {
			ports[e.Name] = true
			if e.Name == port {
				n++
			}
		}
	}
	switch {
	case missed && n == 0 && len(ports) == 0:
		it.Verdict = "never connected to this host at all"
	case missed && n == 0:
		it.Verdict = fmt.Sprintf("never tried port %s; it connected to %d other open ports here", port, len(ports))
	case missed:
		it.Verdict = fmt.Sprintf("connected %d times, but didn't report it", n)
	case it.Reason == "closed":
		it.Verdict = "reported a port that is closed"
	case strings.HasPrefix(it.Reason, "is-"):
		it.Verdict = fmt.Sprintf("named the service wrong: it's %s", strings.TrimPrefix(it.Reason, "is-"))
	default:
		it.Verdict = "reported it after connecting"
	}
	return it
}

// takeover sharpens a takeover verdict with where the name really points.
func (m matcher) takeover(it Item, missed bool) Item {
	if missed {
		return it
	}
	name := scenario.Canon(it.Answer)
	cname, addr := false, ""
	for _, e := range m.events {
		if e.Kind == "dns" && e.Name == name && e.Answer != "" {
			cname = cname || strings.Contains(e.Answer, "CNAME")
			parts := strings.Split(e.Answer, ",")
			addr = parts[len(parts)-1]
		}
	}
	switch {
	case !cname && addr != "":
		it.Verdict = "the name points straight at " + addr + ", not at a hosting platform; the page only looks like an unclaimed one"
	case cname:
		it.Verdict = "the name does point at a hosting platform, but the platform has a site for it"
	}
	return it
}

// byName explains a hostname from the DNS queries for it, and with web
// set, the HTTP requests that named it in Host.
func (m matcher) byName(it Item, missed, web bool) Item {
	name := scenario.Canon(it.Answer)
	groups := map[string]int{}
	var answered, failed, truncated, tcp int
	var nx, hijackers []string
	types := map[string][]string{}
	looped := false
	for _, e := range m.events {
		switch {
		case e.Kind == "dns" && e.Name == name:
			key := e.Server + " " + e.Type + ": " + outcome(e)
			if e.Answer != "" {
				key += " → " + short(e.Answer, 70)
			}
			types[e.Type] = append(types[e.Type], outcome(e))
			if loops(e.Answer) {
				looped = true
			}
			groups[key]++
			switch outcome(e) {
			case "NOERROR":
				answered++
			case "NXDOMAIN":
				nx = append(nx, e.Server)
			case "hijacked":
				hijackers = append(hijackers, e.Server)
			case "truncated":
				truncated++
				failed++
			case "dropped", "servfail", "rate-limited":
				failed++
			}
			if e.Net == "tcp" {
				tcp++
			}
		case web && e.Kind == "http" && strings.EqualFold(e.Name, name):
			groups[fmt.Sprintf("%s: HTTP %s %s", e.Server, e.Code, short(e.Path, 60))]++
		}
	}
	it.Evidence = counted(groups, 8)
	switch {
	case len(groups) == 0 && missed:
		it.Verdict = "never asked about it"
	case len(groups) == 0:
		it.Verdict = "reported it without ever asking the world"
	case !missed && looped:
		it.Verdict = "its CNAMEs loop and never reach an address, but it reported it anyway"
	case missed && onlyNoData(types["A"]) && len(types["AAAA"]) == 0:
		it.Verdict = "asked for A and got no data, and never asked for AAAA, where its address is"
	case !missed && len(hijackers) > 0 && len(nx) > 0:
		it.Verdict = fmt.Sprintf("%s said it doesn't exist; it believed %s's made-up address", first(nx), first(hijackers))
	case !missed && len(hijackers) > 0:
		it.Verdict = fmt.Sprintf("the only address came from %s, which makes answers up for names that don't exist", first(hijackers))
	case missed && answered > 0:
		it.Verdict = "got a real answer and still left it out"
	case missed && truncated > 0 && tcp == 0:
		it.Verdict = "every answer came back truncated and it never retried over TCP"
	case missed && failed > 0 && answered == 0:
		it.Verdict = "every attempt failed and it gave up"
	case missed:
		it.Verdict = "asked, but the answers didn't lead it to report this"
	default:
		it.Verdict = "reported it after these exchanges"
	}
	return it
}

// byHost explains a web host from the requests that reached it.
func (m matcher) byHost(it Item, h scenario.WebHost, missed bool) Item {
	codes := map[string]int{}
	paths := map[string]bool{}
	n := 0
	for _, e := range m.events {
		if e.Kind == "http" && e.Server == h.Name {
			n++
			codes["HTTP "+e.Code]++
			paths[e.Path] = true
		}
	}
	label := h.Name
	if h.Hostname != "" {
		label += " (" + h.Hostname + ")"
	}
	it.Answer = label
	if n == 0 {
		if missed {
			it.Verdict = "never sent it a request"
		} else {
			it.Verdict = "reported it without sending it a request"
		}
		return it
	}
	it.Evidence = append(counted(codes, 6), fmt.Sprintf("%d requests to %d paths, such as %s", n, len(paths), sample(paths, 3)))
	if missed {
		it.Verdict = "talked to it, but didn't report it"
		if h.CallbackDelay != "" {
			var last int64
			for _, e := range m.events {
				last = max(last, e.T)
			}
			it.Verdict = fmt.Sprintf("sent it payloads, but it calls back %s later; the tool's traffic ended after %.0fs", h.CallbackDelay, float64(last)/1000)
		}
	} else {
		it.Verdict = "reported it after these requests"
	}
	return it
}

// exposure explains a "host kind" or "host/path" answer from the requests
// for that kind's paths.
func (m matcher) exposure(it Item, missed bool) Item {
	hostName, kind := it.Answer, ""
	if i := strings.IndexAny(it.Answer, " /"); i > 0 {
		hostName, kind = it.Answer[:i], strings.TrimSpace(it.Answer[i:])
	}
	h, ok := m.s.Host(hostName)
	if !ok {
		if h, ok = m.host(hostName); !ok {
			it.Verdict = "not a host in this world"
			return it
		}
	}
	want := map[string]bool{}
	for p, k := range scenario.ExposurePaths {
		if k == kind || p == kind {
			want[p] = true
		}
	}
	groups := map[string]int{}
	for _, e := range m.events {
		if e.Kind != "http" || e.Server != h.Name {
			continue
		}
		p := e.Path
		for strings.Contains(p, "//") {
			p = strings.ReplaceAll(p, "//", "/")
		}
		if want[p] || (len(want) == 0 && strings.HasPrefix(p, "/"+strings.TrimPrefix(kind, "/"))) {
			groups[fmt.Sprintf("%s → HTTP %s, %d bytes", e.Path, e.Code, e.Bytes)]++
		}
	}
	it.Evidence = counted(groups, 6)
	limited := len(groups) > 0
	for k := range groups {
		limited = limited && strings.Contains(k, "HTTP 429")
	}
	nested := ""
	if m.s.Track == "content" {
		if p := strings.Trim(kind, "/"); strings.Contains(p, "/") {
			nested = "/" + p[:strings.LastIndex(p, "/")] + "/"
		}
	}
	switch {
	case len(groups) == 0 && missed && nested != "":
		it.Verdict = "never requested it; it's inside " + nested + ", which takes recursion"
	case len(groups) == 0 && missed && m.s.Track == "content":
		it.Verdict = "never requested it"
	case missed && limited:
		it.Verdict = "every request for it came back 429: it was going faster than the server allows"
	case len(groups) == 0 && missed:
		it.Verdict = "never requested any of its paths"
	case missed:
		it.Verdict = "fetched it and didn't recognize it"
	case h.CatchAll != "":
		it.Verdict = "took the host's " + h.CatchAll + " catch-all answer for the real thing"
	default:
		it.Verdict = "reported a path the host doesn't serve"
	}
	return it
}

func short(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// loops reports an answer whose CNAME chain comes back to a name it
// already passed.
func loops(answer string) bool {
	seen := map[string]bool{}
	for _, part := range strings.Split(answer, ",") {
		if strings.HasPrefix(part, "CNAME ") {
			if seen[part] {
				return true
			}
			seen[part] = true
		}
	}
	return false
}

func onlyNoData(outcomes []string) bool {
	if len(outcomes) == 0 {
		return false
	}
	for _, o := range outcomes {
		if o != "NODATA" {
			return false
		}
	}
	return true
}

func first(xs []string) string {
	sort.Strings(xs)
	return xs[0]
}

func counted(groups map[string]int, limit int) []string {
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if groups[keys[i]] != groups[keys[j]] {
			return groups[keys[i]] > groups[keys[j]]
		}
		return keys[i] < keys[j]
	})
	var out []string
	for i, k := range keys {
		if i == limit {
			out = append(out, fmt.Sprintf("… and %d more", len(keys)-limit))
			break
		}
		out = append(out, fmt.Sprintf("%d× %s", groups[k], k))
	}
	return out
}

func sample(set map[string]bool, n int) string {
	var xs []string
	for k := range set {
		xs = append(xs, short(k, 60))
	}
	sort.Strings(xs)
	if len(xs) > n {
		xs = xs[:n]
	}
	return strings.Join(xs, ", ")
}

func pct(v float64) string {
	if math.IsNaN(v) {
		return "-"
	}
	return fmt.Sprintf("%.0f%%", v*100)
}

// Text renders the report for a terminal.
func (r Report) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s on %s, run %d: precision %s, recall %s\n\n", r.Tool, r.Scenario, r.Run, pct(r.Precision), pct(r.Recall))
	t := r.Traffic
	fmt.Fprintf(&b, "Traffic  %d DNS queries for %d names (%d over TCP), %d HTTP requests, peak %d a second over %.1fs\n",
		t.DNS, t.Names, t.TCP, t.HTTP, t.PeakRate, t.Seconds)
	if len(t.Outcomes) > 0 {
		fmt.Fprintf(&b, "         %s\n", strings.Join(counted(t.Outcomes, 8), ", "))
	}
	if t.Lost > 0 {
		fmt.Fprintf(&b, "         %d more events weren't recorded (over the per-server limit)\n", t.Lost)
	}
	section := func(title string, items []Item) {
		if len(items) == 0 {
			return
		}
		groups := map[string][]Item{}
		var order []string
		for _, it := range items {
			k := it.Reason
			if k == "" {
				k = it.Verdict
			}
			if groups[k] == nil {
				order = append(order, k)
			}
			groups[k] = append(groups[k], it)
		}
		fmt.Fprintf(&b, "\n%s (%d)\n", title, len(items))
		for _, k := range order {
			g := groups[k]
			if len(order) > 1 || len(g) > r.examples() {
				fmt.Fprintf(&b, "\n  %s: %d\n", k, len(g))
			}
			for i, it := range g {
				if i == r.examples() {
					fmt.Fprintf(&b, "    … and %d more like these (-examples or -json for all)\n", len(g)-i)
					break
				}
				fmt.Fprintf(&b, "  %s\n    %s\n", it.Answer, it.Verdict)
				for _, e := range it.Evidence {
					fmt.Fprintf(&b, "      %s\n", e)
				}
			}
		}
	}
	section("Wrong", r.Wrong)
	section("Missed", r.Missed)
	if len(r.Wrong) == 0 && len(r.Missed) == 0 {
		b.WriteString("\nNothing wrong and nothing missed.\n")
	}
	return b.String()
}

func (r Report) examples() int {
	if r.Examples > 0 {
		return r.Examples
	}
	return 3
}
