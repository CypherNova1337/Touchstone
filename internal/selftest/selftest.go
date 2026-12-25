package selftest

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/CypherNova1337/touchstone/internal/scenario"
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

// Run sends every probe in the scenario. addrOf maps a resolver name to the
// host:port it is listening on.
func Run(s *scenario.Scenario, addrOf func(name string) string) ([]Result, bool) {
	all := true
	var out []Result
	for _, p := range s.Selftest {
		tries := p.Tries
		if tries <= 0 {
			tries = 1
		}
		var res Result
		for i := 0; i < tries; i++ {
			res = probe(p, addrOf(p.Via))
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

func (r Result) String() string {
	mark := "ok  "
	if !r.OK {
		mark = "FAIL"
	}
	return fmt.Sprintf("%s %-40s via %-10s want %-14s got %s", mark, r.Probe.Query, r.Probe.Via, r.Probe.Expect, r.Got)
}
