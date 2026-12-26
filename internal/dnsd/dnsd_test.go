package dnsd

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/selftest"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

func start(t *testing.T, r scenario.Resolver) *Server {
	t.Helper()
	s := &scenario.Scenario{World: scenario.World{
		Zones: []scenario.Zone{{Name: "t.test", Records: []scenario.Record{
			{Name: "www", Type: "A", Value: "192.0.2.1"},
			{Name: "*.wild", Type: "A", Value: "198.51.100.5"},
		}}},
		Resolvers: []scenario.Resolver{r},
	}}
	srv := New(s, r, zone.New(s))
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	return srv
}

func ask(t *testing.T, addr, name, network string, probe bool) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	if probe {
		selftest.MarkProbe(m)
	}
	c := &dns.Client{Net: network, Timeout: time.Second}
	r, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("%s %s: %v", network, name, err)
	}
	return r
}

func TestAnswersAndCounts(t *testing.T) {
	srv := start(t, scenario.Resolver{Name: "honest", IP: "10.77.0.2"})
	if r := ask(t, srv.Addr(), "WWW.t.test", "udp", false); len(r.Answer) != 1 || r.Answer[0].Header().Name != "WWW.t.test." {
		t.Fatalf("www: %v", r)
	}
	if r := ask(t, srv.Addr(), "x.wild.t.test", "tcp", false); len(r.Answer) != 1 {
		t.Fatalf("wildcard: %v", r)
	}
	if r := ask(t, srv.Addr(), "nope.t.test", "udp", false); r.Rcode != dns.RcodeNameError || len(r.Ns) != 1 {
		t.Fatalf("nxdomain: %v", r)
	}
	ask(t, srv.Addr(), "www.t.test", "udp", true)
	st := srv.Stats()
	if st.Queries != 3 || st.UDP != 2 || st.TCP != 1 {
		t.Fatalf("self-test probes must not be counted: %+v", st)
	}
}

func TestMisbehaviours(t *testing.T) {
	hij := start(t, scenario.Resolver{Name: "h", IP: "10.77.0.3", HijackIP: "198.51.100.99"})
	if r := ask(t, hij.Addr(), "nope.t.test", "udp", false); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Fatalf("hijack: %v", r)
	}
	tcp := start(t, scenario.Resolver{Name: "t", IP: "10.77.0.4", TCPOnly: true})
	if r := ask(t, tcp.Addr(), "www.t.test", "udp", false); !r.Truncated {
		t.Fatal("tcp_only should truncate UDP")
	}
	if r := ask(t, tcp.Addr(), "www.t.test", "tcp", false); r.Truncated || len(r.Answer) != 1 {
		t.Fatalf("tcp_only over TCP: %v", r)
	}
	lim := start(t, scenario.Resolver{Name: "l", IP: "10.77.0.5", QPS: 2})
	refused := 0
	for i := 0; i < 5; i++ {
		if ask(t, lim.Addr(), "www.t.test", "udp", false).Rcode == dns.RcodeRefused {
			refused++
		}
	}
	if refused != 3 {
		t.Fatalf("qps 2: refused %d of 5", refused)
	}
}

func TestListenBothFindsAPort(t *testing.T) {
	// Hold TCP ports so some of the UDP picks collide.
	var held []net.Listener
	for i := 0; i < 200; i++ {
		if ln, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
			held = append(held, ln)
		}
	}
	defer func() {
		for _, ln := range held {
			ln.Close()
		}
	}()
	for i := 0; i < 50; i++ {
		pc, ln, err := ListenBoth("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if pc.LocalAddr().String() != ln.Addr().String() {
			t.Fatal("ports differ")
		}
		pc.Close()
		ln.Close()
	}
}
