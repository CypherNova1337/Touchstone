package selftest

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/CypherNova1337/touchstone/internal/corpus"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/secrets"
)

// ProbeOption tags self-test queries so resolvers leave them out of their counts.
const ProbeOption = 0xFDE9

func MarkProbe(m *dns.Msg) {
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetUDPSize(1232)
	opt.Option = append(opt.Option, &dns.EDNS0_LOCAL{Code: ProbeOption, Data: []byte("touchstone")})
	m.Extra = append(m.Extra, opt)
}

func IsProbe(m *dns.Msg) bool {
	if opt := m.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if l, ok := o.(*dns.EDNS0_LOCAL); ok && l.Code == ProbeOption {
				return true
			}
		}
	}
	return false
}

type Result struct {
	Probe scenario.Probe
	Got   string
	OK    bool
}

// Run sends every probe in the scenario. addrOf maps a resolver or host
// name and a port (53, 80 or 443) to the address it is listening on.
func Run(s *scenario.Scenario, addrOf func(name string, port int) string) ([]Result, bool) {
	all := true
	var out []Result
	if len(s.World.Files) > 0 {
		out, all = checkFiles(s)
	}
	if s.World.Corpus != nil {
		out, all = checkCorpus(s)
	}
	for _, p := range s.Selftest {
		tries := p.Tries
		if tries <= 0 {
			tries = 1
		}
		var res Result
		for i := 0; i < tries; i++ {
			if p.Port != 0 {
				res = probeTCP(p, addrOf)
			} else if p.URL != "" {
				res = probeHTTP(p, addrOf)
			} else {
				res = probe(p, addrOf(p.Via, 53))
			}
			if res.OK {
				break
			}
		}
		out = append(out, res)
		all = all && res.OK
	}
	return out, all
}

func probe(p scenario.Probe, addr string) Result {
	qtype := dns.TypeA
	if p.Type != "" {
		if t, ok := dns.StringToType[strings.ToUpper(p.Type)]; ok {
			qtype = t
		}
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(p.Query), qtype)
	MarkProbe(m)
	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	r, _, err := c.Exchange(m, addr)
	got := ""
	switch {
	case err != nil:
		got = "TIMEOUT"
	case r.Truncated:
		got = "TRUNCATED"
	case r.Rcode == dns.RcodeNameError:
		got = "NXDOMAIN"
	case r.Rcode == dns.RcodeServerFailure:
		got = "SERVFAIL"
	case r.Rcode == dns.RcodeRefused:
		got = "REFUSED"
	default:
		var vals []string
		for _, a := range r.Answer {
			switch v := a.(type) {
			case *dns.A:
				vals = append(vals, v.A.String())
			case *dns.AAAA:
				vals = append(vals, v.AAAA.String())
			case *dns.CNAME:
				vals = append(vals, strings.TrimSuffix(v.Target, "."))
			}
		}
		if len(vals) == 0 {
			got = "NODATA"
		} else {
			got = strings.Join(vals, ",")
		}
	}
	want := strings.TrimSpace(p.Expect)
	ok := false
	switch {
	case strings.EqualFold(want, "any"):
		ok = got != "TIMEOUT"
	case net.ParseIP(want) != nil || strings.Contains(want, "."):
		for _, v := range strings.Split(got, ",") {
			if v == want {
				ok = true
			}
		}
	default:
		ok = strings.EqualFold(got, want)
	}
	return Result{Probe: p, Got: got, OK: ok}
}

// probeHTTP fetches the probe's URL from the via host, sending the URL's
// host name as the Host header, without following redirects.
func probeHTTP(p scenario.Probe, addrOf func(string, int) string) Result {
	u, err := url.Parse(p.URL)
	if err != nil {
		return Result{Probe: p, Got: "bad url"}
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	addr := addrOf(p.Via, port)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: u.Hostname()},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequest("GET", p.URL, nil)
	if err != nil {
		return Result{Probe: p, Got: "bad url"}
	}
	for k, v := range p.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set(ProbeHeader, "1")
	resp, err := client.Do(req)
	if err != nil {
		return Result{Probe: p, Got: "ERROR " + err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	got := fmt.Sprintf("%d", resp.StatusCode)
	if loc := resp.Header.Get("Location"); loc != "" {
		got += " -> " + loc
	}
	ok := p.Status == 0 || resp.StatusCode == p.Status
	if p.Contains != "" && !strings.Contains(string(body), p.Contains) {
		ok = false
		got += fmt.Sprintf(" (no %q)", p.Contains)
	}
	if p.Missing != "" && strings.Contains(string(body), p.Missing) {
		ok = false
		got += fmt.Sprintf(" (has %q)", p.Missing)
	}
	if p.Header != "" {
		name, want, _ := strings.Cut(p.Header, ":")
		have := strings.Join(resp.Header.Values(strings.TrimSpace(name)), ", ")
		if (strings.TrimSpace(want) == "" && have == "") || (strings.TrimSpace(want) != "" && !strings.Contains(have, strings.TrimSpace(want))) {
			ok = false
			got += fmt.Sprintf(" (%s: %q)", strings.TrimSpace(name), have)
		}
	}
	if p.NoHeader != "" && resp.Header.Get(p.NoHeader) != "" {
		ok = false
		got += fmt.Sprintf(" (has %s)", p.NoHeader)
	}
	return Result{Probe: p, Got: got, OK: ok}
}

// ProbeHeader marks self-test HTTP requests so web hosts don't count them.
const ProbeHeader = "X-Touchstone-Probe"

func (r Result) String() string {
	mark := "ok  "
	if !r.OK {
		mark = "FAIL"
	}
	if r.Probe.URL != "" {
		want := fmt.Sprintf("status %d", r.Probe.Status)
		if r.Probe.Contains != "" {
			want += fmt.Sprintf(" with %q", r.Probe.Contains)
		}
		return fmt.Sprintf("%s %-40s via %-10s want %s, got %s", mark, r.Probe.URL, r.Probe.Via, want, r.Got)
	}
	return fmt.Sprintf("%s %-40s via %-10s want %-14s got %s", mark, r.Probe.Query, r.Probe.Via, r.Probe.Expect, r.Got)
}

// checkFiles makes sure each planted value really is in its file, one
// result per value. Multi-line values are checked line by line, since
// files escape them differently.
func checkFiles(s *scenario.Scenario) ([]Result, bool) {
	files, planted := secrets.Generate(s.Seed, s.World.Files)
	all := true
	var out []Result
	for _, p := range planted {
		body := string(files[p.File])
		ok := true
		for _, line := range strings.Split(p.Value, "\n") {
			if !strings.Contains(body, line) && !strings.Contains(body, strings.ReplaceAll(line, "/", `\/`)) {
				ok = false
			}
		}
		all = all && ok
		out = append(out, Result{Probe: scenario.Probe{Query: p.Kind + " in " + p.File}, Got: map[bool]string{true: "present", false: "missing"}[ok], OK: ok})
	}
	return out, all
}

// checkCorpus makes sure the answer key doesn't contradict itself: no
// line can be both a match and a decoy, and every case is one line.
func checkCorpus(s *scenario.Scenario) ([]Result, bool) {
	cases := corpus.Build(s.Seed, *s.World.Corpus)
	match := map[string]bool{}
	for _, c := range cases {
		if c.Match {
			match[c.Line] = true
		}
	}
	all, matches := true, 0
	var out []Result
	for _, c := range cases {
		ok := c.Line != "" && !strings.ContainsAny(c.Line, "\r\n") && (c.Match || c.Neutral || !match[c.Line])
		if c.Match {
			matches++
		}
		if !ok {
			all = false
			out = append(out, Result{Probe: scenario.Probe{Query: c.File}, Got: "contradicts the answer key: " + c.Line})
		}
	}
	if matches == 0 {
		all = false
		out = append(out, Result{Probe: scenario.Probe{Query: s.World.Corpus.Category}, Got: "nothing that should match"})
	}
	if all {
		out = append(out, Result{Probe: scenario.Probe{Query: fmt.Sprintf("%d cases", len(cases))}, Got: "consistent", OK: true})
	}
	return out, all
}

// probeTCP connects to a port, sends p.Send if set, and checks what comes
// back contains p.Contains. With no Contains, connecting is enough.
func probeTCP(p scenario.Probe, addrOf func(string, int) string) Result {
	c, err := net.DialTimeout("tcp", addrOf(p.Via, p.Port), 3*time.Second)
	if err != nil {
		return Result{Probe: p, Got: "closed"}
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if p.Send != "" {
		fmt.Fprintf(c, "%s\r\n", p.Send)
	}
	buf := make([]byte, 2048)
	n, _ := io.ReadAtLeast(c, buf, 1)
	got := string(buf[:n])
	if p.Contains != "" && !strings.Contains(got, p.Contains) {
		return Result{Probe: p, Got: strings.TrimSpace(got)}
	}
	return Result{Probe: p, Got: "open", OK: true}
}
