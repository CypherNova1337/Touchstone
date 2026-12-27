// Package world starts every resolver, web host and collector of a scenario
// in this process, for self-tests, the test suite and manual poking.
package world

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"github.com/CypherNova1337/touchstone/internal/dnsd"
	"github.com/CypherNova1337/touchstone/internal/oastd"
	"github.com/CypherNova1337/touchstone/internal/portd"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/webd"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

type Running struct {
	DNS        map[string]*dnsd.Server
	Web        map[string]*webd.Server
	Ports      map[string]*portd.Server
	Collectors map[string]*oastd.Server
	addr       map[string]map[int]string
	byIP       map[string]string // "ip:port" in the scenario -> where it really listens
}

// Bind decides where each server listens. It gets the server's scenario
// address and its port (53, 80 or 443) and returns host:port.
type Bind func(ip string, port int) string

// Ephemeral binds every server to a random port on 127.0.0.1.
func Ephemeral(string, int) string { return "127.0.0.1:0" }

func Start(s *scenario.Scenario, bind Bind) (*Running, error) {
	r := &Running{DNS: map[string]*dnsd.Server{}, Web: map[string]*webd.Server{}, Ports: map[string]*portd.Server{}, Collectors: map[string]*oastd.Server{},
		addr: map[string]map[int]string{}, byIP: map[string]string{}}
	note := func(name, ip string, port int, real string) {
		if r.addr[name] == nil {
			r.addr[name] = map[int]string{}
		}
		r.addr[name][port] = real
		if real != "" {
			r.byIP[net.JoinHostPort(ip, strconv.Itoa(port))] = real
		}
	}

	// Collectors first: resolvers forward to them, targets call back to them.
	for _, h := range s.World.Hosts {
		if h.Role != "collector" {
			continue
		}
		c := oastd.New(s, h)
		if err := c.Start(bind(h.IP, 80), bind(h.IP, 443), bind(h.IP, 53), ""); err != nil {
			r.Stop()
			return nil, fmt.Errorf("collector %s: %w", h.Name, err)
		}
		r.Collectors[h.Name] = c
		for _, p := range []int{53, 80, 443} {
			note(h.Name, h.IP, p, c.Addr(p))
		}
	}

	w := zone.New(s)
	for _, res := range s.World.Resolvers {
		srv := dnsd.New(s, res, w)
		for _, z := range s.World.Zones {
			if z.Forward != "" {
				if a := r.Addr(z.Forward[1:], 53); a != "" {
					srv.SetForward(z.Name, a)
				}
			}
		}
		if err := srv.Start(bind(res.IP, 53)); err != nil {
			r.Stop()
			return nil, fmt.Errorf("resolver %s: %w", res.Name, err)
		}
		r.DNS[res.Name] = srv
		note(res.Name, res.IP, 53, srv.Addr())
	}

	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if real, ok := r.byIP[addr]; ok {
			addr = real
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	for _, h := range s.World.Hosts {
		if h.Role == "collector" {
			continue
		}
		if h.Role == "ports" {
			ps := portd.New(h)
			if err := ps.Start(func(port int) string { return bind(h.IP, port) }); err != nil {
				r.Stop()
				return nil, fmt.Errorf("host %s: %w", h.Name, err)
			}
			r.Ports[h.Name] = ps
			for _, p := range s.OpenPorts() {
				if p.Host.Name == h.Name {
					note(h.Name, h.IP, p.Number, ps.Addr(p.Number))
				}
			}
			continue
		}
		srv := webd.New(s, h)
		if trusted := s.TrustedResolvers(); len(trusted) > 0 {
			srv.SetResolver(r.Addr(trusted[0].Name, 53))
		}
		srv.SetDialer(dial)
		if err := srv.Start(bind(h.IP, 80), bind(h.IP, 443)); err != nil {
			r.Stop()
			return nil, fmt.Errorf("host %s: %w", h.Name, err)
		}
		r.Web[h.Name] = srv
		http, https := srv.Addrs()
		note(h.Name, h.IP, 80, http)
		note(h.Name, h.IP, 443, https)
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
	for _, s := range r.Ports {
		s.Stop()
	}
	for _, s := range r.DNS {
		s.Stop()
	}
	for _, s := range r.Web {
		s.Stop()
	}
	for _, s := range r.Collectors {
		s.Stop()
	}
}

// WriteTraces saves every server's trace into dir, named like the stats
// files of a docker run.
func (r *Running) WriteTraces(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, s := range r.DNS {
		if err := s.WriteTrace(filepath.Join(dir, name+".trace.jsonl")); err != nil {
			return err
		}
	}
	for name, s := range r.Web {
		if err := s.WriteTrace(filepath.Join(dir, "web-"+name+".trace.jsonl")); err != nil {
			return err
		}
	}
	for name, s := range r.Ports {
		if err := s.WriteTrace(filepath.Join(dir, "web-"+name+".trace.jsonl")); err != nil {
			return err
		}
	}
	return nil
}
