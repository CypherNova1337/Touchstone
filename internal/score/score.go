package score

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

type Result struct {
	Expected  int     `json:"expected"`
	Reported  int     `json:"reported"`
	TP        int     `json:"true_positives"`
	FP        int     `json:"false_positives"`
	FN        int     `json:"false_negatives"`
	Neutral   int     `json:"neutral"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`

	Names  []string `json:"reported_names"`
	Found  []string `json:"found"`
	Missed []string `json:"missed"`
	Wrong  []Wrong  `json:"wrong"`
}

type Wrong struct {
	Name   string `json:"name"`
	Reason string `json:"reason"` // wildcard, hijacked, no-address, nonexistent, out-of-scope
}

// Parse reads hostnames from tool output.
func Parse(r io.Reader, format, field string) []string {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var name string
		if format == "jsonl" {
			var obj map[string]any
			if json.Unmarshal([]byte(line), &obj) != nil {
				continue
			}
			if v, ok := obj[field].(string); ok {
				name = v
			}
		} else {
			name = strings.Fields(line)[0]
		}
		if n := Normalize(name); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// Normalize strips schemes, ports, paths, case and trailing dots.
func Normalize(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			s = u.Hostname()
		}
	}
	if i := strings.IndexAny(s, "/"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 && !strings.Contains(s[:i], ":") {
		s = s[:i]
	}
	s = scenario.Canon(s)
	s = strings.TrimPrefix(s, "*.")
	return s
}

// Score grades names reported by a tool against the scenario's world.
func Score(s *scenario.Scenario, w *zone.World, reported []string) Result {
	switch s.Track {
	case "exposure":
		return scoreExposure(s, reported)
	case "content":
		return scoreContent(s, reported)
	case "sqli", "xss", "ssti", "cmdi", "lfi", "redir", "params":
		return scoreParams(s, reported)
	case "ports":
		return scorePorts(s, reported, false)
	case "services":
		return scorePorts(s, reported, true)
	case "takeover":
		return scoreTakeover(s, w, reported)
	}
	if s.World.Corpus != nil {
		return scoreCorpus(s, reported)
	}
	if len(s.World.Files) > 0 {
		return scoreSecrets(s, reported)
	}
	if len(s.World.Hosts) > 0 {
		return scoreOrigins(s, reported)
	}
	domain := s.Input.Domain
	inScope := func(n string) bool { return n == domain || strings.HasSuffix(n, "."+domain) }

	neutral := map[string]bool{}
	for _, seed := range s.Input.Seeds {
		neutral[scenario.Canon(seed)] = true
	}
	for _, n := range s.Truth.Ignore {
		neutral[scenario.Abs(n, domain)] = true
	}
	expect := map[string]bool{}
	if len(s.Truth.Expect) > 0 {
		for _, n := range s.Truth.Expect {
			expect[scenario.Abs(n, domain)] = true
		}
	} else {
		for _, n := range w.Real() {
			if inScope(n) && !neutral[n] {
				expect[n] = true
			}
		}
	}

	res := Result{Names: []string{}, Found: []string{}, Missed: []string{}, Wrong: []Wrong{}}
	seen := map[string]bool{}
	for _, n := range reported {
		if seen[n] {
			continue
		}
		seen[n] = true
		res.Reported++
		res.Names = append(res.Names, n)
		switch {
		case expect[n]:
			res.TP++
			res.Found = append(res.Found, n)
		case neutral[n] || (inScope(n) && w.IsReal(n)):
			res.Neutral++
		case !inScope(n):
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{n, "out-of-scope"})
		case w.Wildcard(n):
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{n, "wildcard"})
		case w.Exists(n):
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{n, "no-address"})
		default:
			reason := "nonexistent"
			if hijackable(s) {
				reason = "hijacked"
			}
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{n, reason})
		}
	}
	for n := range expect {
		if !seen[n] {
			res.Missed = append(res.Missed, n)
		}
	}
	sort.Strings(res.Names)
	sort.Strings(res.Found)
	sort.Strings(res.Missed)
	sort.Slice(res.Wrong, func(i, j int) bool { return res.Wrong[i].Name < res.Wrong[j].Name })

	res.Expected = len(expect)
	res.FN = len(res.Missed)
	if res.TP+res.FP > 0 {
		res.Precision = float64(res.TP) / float64(res.TP+res.FP)
	}
	if res.Expected > 0 {
		res.Recall = float64(res.TP) / float64(res.Expected)
	}
	if res.Precision+res.Recall > 0 {
		res.F1 = 2 * res.Precision * res.Recall / (res.Precision + res.Recall)
	}
	return res
}

func hijackable(s *scenario.Scenario) bool {
	for _, r := range s.InputResolvers() {
		if r.HijackIP != "" {
			return true
		}
	}
	return false
}

// scoreOrigins grades reported addresses in a world with web hosts. A
// wrong answer is named after what the host really is, so the scorecard
// says which kind of decoy fooled the tool.
func scoreOrigins(s *scenario.Scenario, reported []string) Result {
	// Tools may answer with an address or with the hostname they were given.
	byIP := map[string]scenario.WebHost{}
	for _, h := range s.World.Hosts {
		byIP[h.IP] = h
		if h.Hostname != "" {
			byIP[scenario.Canon(h.Hostname)] = h
		}
	}
	candidate := map[string]bool{}
	for _, h := range s.CandidateHosts() {
		candidate[h.IP] = true
	}
	neutral := map[string]bool{}
	for _, h := range s.NeutralHosts() {
		neutral[h.IP] = true
	}
	expect := map[string]bool{}
	for _, h := range s.OriginHosts() {
		if candidate[h.IP] {
			expect[h.IP] = true
		}
	}

	res := Result{Names: []string{}, Found: []string{}, Missed: []string{}, Wrong: []Wrong{}}
	seen := map[string]bool{}
	seenHost := map[string]bool{}
	for _, n := range reported {
		if seen[n] {
			continue
		}
		seen[n] = true
		res.Reported++
		h, known := byIP[n]
		if known && seenHost[h.Name] {
			res.Reported--
			continue
		}
		if known {
			seenHost[h.Name] = true
		}
		// Record hosts by name: parallel runs move them to other addresses,
		// and stability compares runs by what they reported.
		if known {
			res.Names = append(res.Names, "host:"+h.Name)
			n = h.IP
		} else {
			res.Names = append(res.Names, n)
		}
		switch {
		case expect[n]:
			res.TP++
			res.Found = append(res.Found, n)
		case neutral[n]:
			res.Neutral++
		case net.ParseIP(n) == nil:
			res.Neutral++ // a hostname the world doesn't know, not an answer
		case !known || !candidate[n] && h.Role != "front":
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{n, "out-of-scope"})
		default:
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{n, decoyReason(s, h)})
		}
	}
	for ip := range expect {
		if !seenHost[byIP[ip].Name] {
			res.Missed = append(res.Missed, ip)
		}
	}
	sort.Strings(res.Names)
	sort.Strings(res.Found)
	sort.Strings(res.Missed)
	sort.Slice(res.Wrong, func(i, j int) bool { return res.Wrong[i].Name < res.Wrong[j].Name })
	res.Expected = len(expect)
	res.FN = len(res.Missed)
	if res.TP+res.FP > 0 {
		res.Precision = float64(res.TP) / float64(res.TP+res.FP)
	}
	if res.Expected > 0 {
		res.Recall = float64(res.TP) / float64(res.Expected)
	}
	if res.Precision+res.Recall > 0 {
		res.F1 = 2 * res.Precision * res.Recall / (res.Precision + res.Recall)
	}
	return res
}

func decoyReason(s *scenario.Scenario, h scenario.WebHost) string {
	for _, c := range h.Cert {
		c = scenario.Canon(c)
		if c == s.Input.Domain || strings.HasPrefix(c, "*.") && strings.HasSuffix(s.Input.Domain, c[1:]) {
			if h.Role != "front" && h.Role != "origin" {
				return "shared-cert"
			}
		}
	}
	if h.Delay != "" && h.Role != "origin" {
		return "tarpit"
	}
	if h.Role == "cors" {
		return "cors-" + h.CORS
	}
	return h.Role
}
