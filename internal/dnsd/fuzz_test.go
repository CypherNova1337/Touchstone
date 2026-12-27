package dnsd

import (
	"net"
	"testing"

	"github.com/miekg/dns"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

// sink is a ResponseWriter that only checks the reply can be packed.
type sink struct {
	t   *testing.T
	tcp bool
}

func (s sink) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53} }
func (s sink) RemoteAddr() net.Addr {
	if s.tcp {
		return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 4000}
	}
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 4000}
}
func (s sink) WriteMsg(m *dns.Msg) error {
	if _, err := m.Pack(); err != nil {
		s.t.Fatalf("reply doesn't pack: %v\n%v", err, m)
	}
	return nil
}
func (s sink) Write(b []byte) (int, error) { return len(b), nil }
func (s sink) Close() error                { return nil }
func (s sink) TsigStatus() error           { return nil }
func (s sink) TsigTimersOnly(bool)         {}
func (s sink) Hijack()                     {}

// FuzzServe throws arbitrary DNS messages at a resolver with every
// misbehaviour switched on. A hostile tool can send anything.
func FuzzServe(f *testing.F) {
	for _, name := range []string{"www.t.test.", "x.wild.t.test.", "nope.t.test.", ".", "a.b.c.d.e.f.g."} {
		for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeTXT, dns.TypeANY, dns.TypeAXFR} {
			m := new(dns.Msg)
			m.SetQuestion(name, qt)
			b, _ := m.Pack()
			f.Add(b, false)
		}
	}
	s := &scenario.Scenario{World: scenario.World{Zones: []scenario.Zone{{Name: "t.test", Records: []scenario.Record{
		{Name: "www", Type: "A", Value: "192.0.2.1"},
		{Name: "alias", Type: "CNAME", Value: "www"},
		{Name: "loop1", Type: "CNAME", Value: "loop2"},
		{Name: "loop2", Type: "CNAME", Value: "loop1"},
		{Name: "*.wild", Type: "A", Value: "198.51.100.5"},
		{Name: "txt", Type: "TXT", Value: "hello"},
	}}}}}
	r := scenario.Resolver{Name: "evil", IP: "10.77.0.2", HijackIP: "198.51.100.99", Drop: 0.2, Servfail: 0.2, TCPOnly: true, QPS: 1000}
	srv := New(s, r, zone.New(s))
	f.Fuzz(func(t *testing.T, raw []byte, tcp bool) {
		m := new(dns.Msg)
		if m.Unpack(raw) != nil {
			return
		}
		srv.serve(sink{t: t, tcp: tcp}, m)
	})
}
