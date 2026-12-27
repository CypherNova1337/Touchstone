package dnsd

import (
	"encoding/json"
	"math/rand"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/selftest"
	"github.com/CypherNova1337/touchstone/internal/trace"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

// Stats is written to the log file when the server stops.
type Stats struct {
	Resolver  string         `json:"resolver"`
	Queries   int            `json:"queries"`
	UDP       int            `json:"udp"`
	TCP       int            `json:"tcp"`
	Dropped   int            `json:"dropped"`
	Refused   int            `json:"refused"`
	Servfail  int            `json:"servfail"`
	Hijacked  int            `json:"hijacked"`
	OffTarget int            `json:"off_target"` // names outside the domain under test
	ByType    map[string]int `json:"by_type"`
	Unique    int            `json:"unique_names"`
}

type Server struct {
	cfg     scenario.Resolver
	world   *zone.World
	domain  string
	forward map[string]string // zone -> collector address

	mu     sync.Mutex
	rng    *rand.Rand
	stats  Stats
	names  map[string]struct{}
	window time.Time
	inWin  int

	udp, tcp *dns.Server
	trace    *trace.Log
}

func New(s *scenario.Scenario, r scenario.Resolver, world *zone.World) *Server {
	seed := s.Seed
	for _, c := range r.Name {
		seed = seed*31 + int64(c)
	}
	fwd := map[string]string{}
	for _, z := range s.World.Zones {
		if z.Forward != "" {
			if h, ok := s.Host(strings.TrimPrefix(z.Forward, "@")); ok {
				fwd[z.Name] = net.JoinHostPort(h.IP, "53")
			}
		}
	}
	return &Server{
		cfg:     r,
		world:   world,
		forward: fwd,
		domain:  s.Input.Domain,
		rng:     rand.New(rand.NewSource(seed)),
		stats:   Stats{Resolver: r.Name, ByType: map[string]int{}},
		names:   map[string]struct{}{},
		trace:   trace.New(r.Name),
	}
}

// Start listens on addr (host:port) over UDP and TCP and returns once both are up.
func (s *Server) Start(addr string) error {
	pc, ln, err := ListenBoth(addr)
	if err != nil {
		return err
	}
	s.udp = &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(s.serve)}
	s.tcp = &dns.Server{Listener: ln, Handler: dns.HandlerFunc(s.serve)}
	go s.udp.ActivateAndServe()
	go s.tcp.ActivateAndServe()
	return nil
}

func (s *Server) Addr() string { return s.udp.PacketConn.LocalAddr().String() }

// SetForward sends queries for zone to addr, for in-process runs where the
// collector isn't at its scenario address. Call it before Start.
func (s *Server) SetForward(zone, addr string) { s.forward[scenario.Canon(zone)] = addr }

func (s *Server) forwardFor(name string) string {
	for z, addr := range s.forward {
		if name == z || strings.HasSuffix(name, "."+z) {
			return addr
		}
	}
	return ""
}

func (s *Server) Stop() {
	if s.udp != nil {
		s.udp.Shutdown()
	}
	if s.tcp != nil {
		s.tcp.Shutdown()
	}
}

func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.Unique = len(s.names)
	st.ByType = map[string]int{}
	for k, v := range s.stats.ByType {
		st.ByType[k] = v
	}
	return st
}

func (s *Server) WriteStats(path string) error {
	b, err := json.MarshalIndent(s.Stats(), "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return s.trace.WriteFile(trace.PathFor(path))
}

// decide picks what misbehaviour, if any, applies to this query.
func (s *Server) decide(name, qtype string, tcp, probe bool) (drop, refuse, servfail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if probe {
		return s.roll(), false, false
	}
	s.stats.Queries++
	if tcp {
		s.stats.TCP++
	} else {
		s.stats.UDP++
	}
	s.stats.ByType[qtype]++
	s.names[name] = struct{}{}
	if s.domain != "" && name != s.domain && !strings.HasSuffix(name, "."+s.domain) {
		s.stats.OffTarget++
	}

	if s.roll() {
		s.stats.Dropped++
		return true, false, false
	}
	if s.cfg.QPS > 0 {
		now := time.Now()
		if now.Sub(s.window) >= time.Second {
			s.window, s.inWin = now, 0
		}
		s.inWin++
		if s.inWin > s.cfg.QPS {
			s.stats.Refused++
			return false, true, false
		}
	}
	if s.cfg.Servfail > 0 && s.rng.Float64() < s.cfg.Servfail {
		s.stats.Servfail++
		return false, false, true
	}
	return false, false, false
}

func (s *Server) roll() bool {
	return s.cfg.Drop > 0 && s.rng.Float64() < s.cfg.Drop
}

func (s *Server) serve(w dns.ResponseWriter, req *dns.Msg) {
	if len(req.Question) != 1 {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeFormatError)
		w.WriteMsg(m)
		return
	}
	q := req.Question[0]
	qtype := dns.TypeToString[q.Qtype]
	name := scenario.Canon(q.Name)
	_, isTCP := w.RemoteAddr().(*net.TCPAddr)

	probe := selftest.IsProbe(req)
	drop, refuse, servfail := s.decide(name, qtype, isTCP, probe)
	ev := trace.Event{Kind: "dns", From: w.RemoteAddr().String(), Name: name, Type: qtype, Net: "udp"}
	if isTCP {
		ev.Net = "tcp"
	}
	if drop {
		if !probe {
			ev.Code, ev.Note = "none", "dropped"
			s.trace.Add(ev)
		}
		return
	}
	defer func() {
		if !probe {
			s.trace.Add(ev)
		}
	}()
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	switch {
	case refuse:
		m.Rcode = dns.RcodeRefused
		ev.Note = "rate-limited"
	case servfail:
		m.Rcode = dns.RcodeServerFailure
		ev.Note = "servfail"
	case s.cfg.TCPOnly && !isTCP:
		m.Truncated = true
		ev.Note = "truncated"
	case s.forwardFor(name) != "":
		network := "udp"
		if isTCP {
			network = "tcp"
		}
		c := &dns.Client{Net: network, Timeout: 2 * time.Second}
		resp, _, err := c.Exchange(req, s.forwardFor(name))
		if err != nil {
			m.Rcode = dns.RcodeServerFailure
			break
		}
		resp.Id = req.Id
		m = resp
		ev.Note = "forwarded"
	default:
		if s.answer(m, q, name, qtype) {
			ev.Note = "hijacked"
		}
	}
	ev.Code = dns.RcodeToString[m.Rcode]
	var vals []string
	for _, rr := range m.Answer {
		switch v := rr.(type) {
		case *dns.A:
			vals = append(vals, v.A.String())
		case *dns.AAAA:
			vals = append(vals, v.AAAA.String())
		case *dns.CNAME:
			vals = append(vals, "CNAME "+scenario.Canon(v.Target))
		}
	}
	ev.Answer = strings.Join(vals, ",")
	w.WriteMsg(m)
}

// answer fills m from the zones, and reports whether it made the answer up.
func (s *Server) answer(m *dns.Msg, q dns.Question, name, qtype string) bool {
	ans := s.world.Resolve(name, qtype)
	if ans.Rcode == zone.NXDomain && s.cfg.HijackIP != "" {
		s.mu.Lock()
		s.stats.Hijacked++
		s.mu.Unlock()
		if q.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(s.cfg.HijackIP).To4(),
			})
		}
		return true
	}
	if ans.Rcode == zone.NXDomain {
		m.Rcode = dns.RcodeNameError
	}
	// Keep the asker's spelling on the first owner name (0x20 case randomization).
	owner := q.Name
	for _, r := range ans.Records {
		hdrName := dns.Fqdn(r.Name)
		if strings.EqualFold(hdrName, q.Name) {
			hdrName = owner
		}
		hdr := dns.RR_Header{Name: hdrName, Class: dns.ClassINET, Ttl: 60}
		switch r.Type {
		case "A":
			hdr.Rrtype = dns.TypeA
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: net.ParseIP(r.Value).To4()})
		case "AAAA":
			hdr.Rrtype = dns.TypeAAAA
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr, AAAA: net.ParseIP(r.Value)})
		case "CNAME":
			hdr.Rrtype = dns.TypeCNAME
			m.Answer = append(m.Answer, &dns.CNAME{Hdr: hdr, Target: dns.Fqdn(r.Value)})
		case "TXT":
			hdr.Rrtype = dns.TypeTXT
			m.Answer = append(m.Answer, &dns.TXT{Hdr: hdr, Txt: []string{r.Value}})
		}
	}
	if m.Rcode == dns.RcodeNameError || len(m.Answer) == 0 {
		if apex := s.world.Apex(name); apex != "" {
			m.Ns = append(m.Ns, soa(apex))
		}
	}
	return false
}

func soa(apex string) dns.RR {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: dns.Fqdn(apex), Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns:      "ns." + dns.Fqdn(apex),
		Mbox:    "hostmaster." + dns.Fqdn(apex),
		Serial:  1,
		Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 60,
	}
}

// ListenBoth opens UDP and TCP on the same port. When addr asks for any
// free port, the one UDP gets may already be taken for TCP, so it tries
// again with another.
func ListenBoth(addr string) (net.PacketConn, net.Listener, error) {
	_, port, _ := net.SplitHostPort(addr)
	var err error
	for i := 0; i < 20; i++ {
		var pc net.PacketConn
		if pc, err = net.ListenPacket("udp", addr); err != nil {
			return nil, nil, err
		}
		var ln net.Listener
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			return pc, ln, nil
		}
		pc.Close()
		if port != "0" {
			break
		}
	}
	return nil, nil, err
}

// WriteTrace saves what the tool did to this server.
func (s *Server) WriteTrace(path string) error { return s.trace.WriteFile(path) }
