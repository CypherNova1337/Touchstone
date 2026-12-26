// Package world starts every resolver and web host of a scenario in this
// process, for self-tests, the test suite and manual poking.
package world

import (
	"fmt"
	"net"

	"github.com/CypherNova1337/touchstone/internal/dnsd"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/webd"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

type Running struct {
	DNS  map[string]*dnsd.Server
	Web  map[string]*webd.Server
	addr map[string]map[int]string
}

// Bind decides where each server listens. It gets the server's scenario
// address and its port (53, 80 or 443) and returns host:port.
type Bind func(ip string, port int) string

// Ephemeral binds every server to a random port on 127.0.0.1.
func Ephemeral(string, int) string { return "127.0.0.1:0" }

func Start(s *scenario.Scenario, bind Bind) (*Running, error) {
	r := &Running{DNS: map[string]*dnsd.Server{}, Web: map[string]*webd.Server{}, addr: map[string]map[int]string{}}
	w := zone.New(s)
	for _, res := range s.World.Resolvers {
		srv := dnsd.New(s, res, w)
		if err := srv.Start(bind(res.IP, 53)); err != nil {
			r.Stop()
			return nil, fmt.Errorf("resolver %s: %w", res.Name, err)
		}
		r.DNS[res.Name] = srv
		r.addr[res.Name] = map[int]string{53: srv.Addr()}
	}
	for _, h := range s.World.Hosts {
		srv := webd.New(s, h)
		if err := srv.Start(bind(h.IP, 80), bind(h.IP, 443)); err != nil {
			r.Stop()
			return nil, fmt.Errorf("host %s: %w", h.Name, err)
		}
		r.Web[h.Name] = srv
		http, https := srv.Addrs()
		r.addr[h.Name] = map[int]string{80: http, 443: https}
	}
	return r, nil
}

// Addr returns where a named resolver or host listens on a port. A host
// that doesn't listen gets an address that refuses connections.
func (r *Running) Addr(name string, port int) string {
	if a := r.addr[name][port]; a != "" {
		return a
	}
	return net.JoinHostPort("127.0.0.1", "1")
}

func (r *Running) Stop() {
	for _, s := range r.DNS {
		s.Stop()
	}
	for _, s := range r.Web {
		s.Stop()
	}
}
