package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/CypherNova1337/touchstone/internal/dnsd"
	"github.com/CypherNova1337/touchstone/internal/report"
	"github.com/CypherNova1337/touchstone/internal/runner"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/selftest"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

func loadFlags(fs *flag.FlagSet) *scenario.Options {
	o := &scenario.Options{}
	fs.Int64Var(&o.SeedOffset, "seed-offset", 0, "add this to the scenario's seed")
	fs.StringVar(&o.Subnet, "subnet", "", "move the resolvers into this subnet")
	return o
}

func cmdSelftest(args []string) error {
	fs := flag.NewFlagSet("selftest", flag.ExitOnError)
	inside := fs.Bool("inside", false, "probe resolvers at their scenario addresses (used inside the range network)")
	opt := loadFlags(fs)
	fs.Parse(args)
	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"scenarios"}
	}
	scens, err := loadScenarios(paths, *opt)
	if err != nil {
		return err
	}
	failed := 0
	for _, s := range scens {
		var addrOf func(string) string
		stop := func() {}
		if *inside {
			if err := waitTCP(s, 15*time.Second); err != nil {
				return err
			}
			addrOf = func(n string) string { r, _ := s.Resolver(n); return net.JoinHostPort(r.IP, "53") }
		} else {
			addrOf, stop, err = startEphemeral(s)
			if err != nil {
				return err
			}
		}
		results, ok := selftest.Run(s, addrOf)
		stop()
		status := "ok"
		if !ok {
			status = "FAIL"
			failed++
		}
		fmt.Printf("%-4s %s (%d probes)\n", status, s.ID, len(results))
		for _, r := range results {
			if !r.OK {
				fmt.Println("     " + r.String())
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d scenario(s) failed self-test", failed)
	}
	return nil
}

func waitTCP(s *scenario.Scenario, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for _, r := range s.World.Resolvers {
		for {
			c, err := net.DialTimeout("tcp", net.JoinHostPort(r.IP, "53"), time.Second)
			if err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("resolver %s at %s never came up", r.Name, r.IP)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	return nil
}

// startEphemeral runs every resolver on a random loopback port.
func startEphemeral(s *scenario.Scenario) (func(string) string, func(), error) {
	world := zone.New(s)
	servers := map[string]*dnsd.Server{}
	stop := func() {
		for _, srv := range servers {
			srv.Stop()
		}
	}
	for _, r := range s.World.Resolvers {
		srv := dnsd.New(s, r, world)
		if err := srv.Start("127.0.0.1:0"); err != nil {
			stop()
			return nil, nil, err
		}
		servers[r.Name] = srv
	}
	return func(n string) string { return servers[n].Addr() }, stop, nil
}

func cmdList(args []string) error {
	paths := args
	if len(paths) == 0 {
		paths = []string{"scenarios"}
	}
	scens, err := loadScenarios(paths, scenario.Options{})
	if err != nil {
		return err
	}
	for _, s := range scens {
		real := 0
		for _, n := range zone.New(s).Real() {
			if strings.HasSuffix(n, "."+s.Input.Domain) {
				real++
			}
		}
		fmt.Printf("%-24s %-6s %2d names  %d resolvers  %s\n", s.ID, s.Track, real, len(s.World.Resolvers), s.Title)
	}
	return nil
}

func cmdTruth(args []string) error {
	fs := flag.NewFlagSet("truth", flag.ExitOnError)
	opt := loadFlags(fs)
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: touchstone truth [-seed-offset N] SCENARIO")
	}
	s, err := scenario.LoadWith(fs.Arg(0), *opt)
	if err != nil {
		return err
	}
	w := zone.New(s)
	seeds := map[string]bool{}
	for _, n := range s.Input.Seeds {
		seeds[scenario.Canon(n)] = true
	}
	fmt.Printf("# %s: names that exist (%s, seed %d)\n", s.ID, s.Input.Domain, s.Seed)
	for _, n := range w.Real() {
		tag := ""
		if seeds[n] {
			tag = "  (seed)"
		}
		fmt.Printf("%-40s %s%s\n", n, strings.Join(w.Addresses(n), ","), tag)
	}
	if len(s.Truth.Expect) > 0 {
		fmt.Println("\n# scored as expected:")
		for _, n := range s.Truth.Expect {
			fmt.Println(scenario.Abs(n, s.Input.Domain))
		}
	}
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	port := fs.Int("port", 53, "port for every resolver; each gets its own loopback address 127.77.0.x")
	opt := loadFlags(fs)
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: touchstone serve [-port N] SCENARIO")
	}
	s, err := scenario.LoadWith(fs.Arg(0), *opt)
	if err != nil {
		return err
	}
	world := zone.New(s)
	var servers []*dnsd.Server
	for _, r := range s.World.Resolvers {
		srv := dnsd.New(s, r, world)
		addr := net.JoinHostPort(runner.LocalIP(r.IP), fmt.Sprint(*port))
		if err := srv.Start(addr); err != nil {
			return fmt.Errorf("%s: %w", r.Name, err)
		}
		servers = append(servers, srv)
		fmt.Printf("%-12s %s\n", r.Name, addr)
	}
	fmt.Println("serving; Ctrl+C to stop")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	for _, srv := range servers {
		srv.Stop()
		st := srv.Stats()
		fmt.Printf("%-12s %d queries, %d unique names, %d off-target\n", st.Resolver, st.Queries, st.Unique, st.OffTarget)
	}
	return nil
}

// cmdServeDNS runs one resolver inside the range network.
func cmdServeDNS(args []string) error {
	fs := flag.NewFlagSet("serve-dns", flag.ExitOnError)
	path := fs.String("scenario", "", "")
	name := fs.String("resolver", "", "")
	listen := fs.String("listen", "0.0.0.0:53", "")
	stats := fs.String("stats", "", "")
	opt := loadFlags(fs)
	fs.Parse(args)
	s, err := scenario.LoadWith(*path, *opt)
	if err != nil {
		return err
	}
	r, ok := s.Resolver(*name)
	if !ok {
		return fmt.Errorf("no resolver %q in %s", *name, *path)
	}
	srv := dnsd.New(s, r, zone.New(s))
	if err := srv.Start(*listen); err != nil {
		return err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	srv.Stop()
	if *stats != "" {
		return srv.WriteStats(*stats)
	}
	return nil
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	rescore := fs.Bool("rescore", false, "grade every run again from its saved output with the current scenarios and rules")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: touchstone report [-rescore] RESULTS_DIR")
	}
	dir := fs.Arg(0)
	if *rescore {
		results, err := report.Load(dir)
		if err != nil {
			return err
		}
		for i := range results {
			if err := runner.Rescore(results[i].Dir, &results[i]); err != nil {
				return err
			}
		}
		fmt.Printf("rescored %d runs\n", len(results))
	}
	card, err := loadCard(dir)
	if err != nil {
		return err
	}
	if err := report.Write(dir, card); err != nil {
		return err
	}
	fmt.Println(filepath.Join(dir, "scorecard.{md,html,json}"))
	return nil
}

func loadCard(dir string) (report.Card, error) {
	results, err := report.Load(dir)
	if err != nil {
		return report.Card{}, err
	}
	if len(results) == 0 {
		return report.Card{}, fmt.Errorf("no result.json files under %s", dir)
	}
	return report.Build(results), nil
}

func cmdDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	tol := fs.Float64("tolerance", 0.0, "recall may drop this much (0.05 = five points) before it counts as a regression")
	fs.Parse(args)
	if fs.NArg() != 2 {
		return fmt.Errorf("usage: touchstone diff [-tolerance 0.05] OLD_RESULTS NEW_RESULTS")
	}
	old, err := loadCard(fs.Arg(0))
	if err != nil {
		return err
	}
	cur, err := loadCard(fs.Arg(1))
	if err != nil {
		return err
	}
	changes := report.Diff(old, cur, *tol)
	if len(changes) == 0 {
		fmt.Println("no changes")
		return nil
	}
	regressions := 0
	for _, c := range changes {
		mark := "  better"
		switch {
		case c.Regression:
			mark = "  WORSE "
			regressions++
		case c.What == "new" || c.What == "no longer run":
			mark = "        "
		}
		fmt.Printf("%s %-14s %-24s %s\n", mark, c.Tool, c.Scenario, c.What)
	}
	if regressions > 0 {
		return fmt.Errorf("%w: %d regression(s)", errGate, regressions)
	}
	return nil
}
