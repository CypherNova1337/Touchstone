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
	"strings"
	"time"

	"github.com/CypherNova1337/touchstone/internal/appworld"
	"github.com/CypherNova1337/touchstone/internal/dnsd"
	"github.com/CypherNova1337/touchstone/internal/oastd"
	"github.com/CypherNova1337/touchstone/internal/portd"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/sqlworld"
	"github.com/CypherNova1337/touchstone/internal/webd"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

type Running struct {
	DNS        map[string]*dnsd.Server
	Web        map[string]*webd.Server
	Ports      map[string]*portd.Server
	Collectors map[string]*oastd.Server
	containers []string // databases started for this world
	tempDirs   []string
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

	// Databases first: SQL apps connect to them. They run in Docker even
	// here, published only on loopback, since they're a real MariaDB.
	for _, h := range s.World.Hosts {
		if h.Role != "database" {
			continue
		}
		addr, err := r.startDatabase(s, h)
		if err != nil {
			r.Stop()
			return nil, fmt.Errorf("database %s: %w", h.Name, err)
		}
		note(h.Name, h.IP, 3306, addr)
	}

	// Collectors next: resolvers forward to them, targets call back to them.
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
		if h.Role == "database" {
			continue
		}
		srv := webd.New(s, h)
		if h.Role == "sqli" {
			srv.SetDatabase(r.Addr(h.Database, 3306))
		}
		if h.Role == "ssti" || h.Role == "cmdi" {
			sock, err := r.startApp(s, h)
			if err != nil {
				r.Stop()
				return nil, fmt.Errorf("app %s: %w", h.Name, err)
			}
			srv.SetApp(sock)
		}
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
	for _, c := range r.containers {
		sqlworld.Docker("rm", "-f", c)
	}
	for _, d := range r.tempDirs {
		os.RemoveAll(d)
	}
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

// startDatabase runs the world's MariaDB, the same hardened container a
// sealed run uses, published on a free loopback port, and waits for it.
func (r *Running) startDatabase(s *scenario.Scenario, h scenario.WebHost) (string, error) {
	dir, err := os.MkdirTemp("", "touchstone-db-")
	if err != nil {
		return "", err
	}
	r.tempDirs = append(r.tempDirs, dir)
	if err := sqlworld.WriteInit(dir, s.Seed); err != nil {
		return "", err
	}
	os.Chmod(dir, 0o755)
	args := append([]string{"run", "-d", "-p", "127.0.0.1::3306"}, sqlworld.Args(dir)...)
	id, err := sqlworld.Docker(args...)
	if err != nil {
		return "", fmt.Errorf("SQL worlds need Docker for their database: %w", err)
	}
	r.containers = append(r.containers, id)
	port, err := sqlworld.Docker("port", id, "3306/tcp")
	if err != nil {
		return "", err
	}
	addr := strings.TrimSpace(strings.Split(port, "\n")[0])
	if err := sqlworld.WaitReady(addr, 90*time.Second); err != nil {
		return "", err
	}
	return addr, nil
}

// startApp runs the sandboxed app behind a template or command injection
// host, the same container a sealed run uses, and returns its socket.
func (r *Running) startApp(s *scenario.Scenario, h scenario.WebHost) (string, error) {
	pylib, err := appworld.Pylib()
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "ts-app-")
	if err != nil {
		return "", err
	}
	r.tempDirs = append(r.tempDirs, dir)
	if err := appworld.Prepare(dir, s, h); err != nil {
		return "", err
	}
	os.Chmod(dir, 0o755)
	id, err := sqlworld.Docker(append([]string{"run", "-d"}, appworld.Args(dir, pylib)...)...)
	if err != nil {
		return "", fmt.Errorf("template and command injection worlds need Docker for their app: %w", err)
	}
	r.containers = append(r.containers, id)
	sock := appworld.Socket(dir)
	if err := appworld.WaitReady(sock, 60*time.Second); err != nil {
		logs, _ := sqlworld.Docker("logs", "--tail", "20", id)
		return "", fmt.Errorf("%w\n%s", err, logs)
	}
	return sock, nil
}
