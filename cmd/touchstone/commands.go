package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/CypherNova1337/touchstone/internal/appworld"
	"github.com/CypherNova1337/touchstone/internal/corpus"
	"github.com/CypherNova1337/touchstone/internal/dnsd"
	"github.com/CypherNova1337/touchstone/internal/explain"
	"github.com/CypherNova1337/touchstone/internal/lint"
	"github.com/CypherNova1337/touchstone/internal/oastd"
	"github.com/CypherNova1337/touchstone/internal/portd"
	"github.com/CypherNova1337/touchstone/internal/report"
	"github.com/CypherNova1337/touchstone/internal/runner"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/score"
	"github.com/CypherNova1337/touchstone/internal/secrets"
	"github.com/CypherNova1337/touchstone/internal/selftest"
	"github.com/CypherNova1337/touchstone/internal/site"
	"github.com/CypherNova1337/touchstone/internal/sqlworld"
	"github.com/CypherNova1337/touchstone/internal/trace"
	"github.com/CypherNova1337/touchstone/internal/webd"
	"github.com/CypherNova1337/touchstone/internal/world"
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
		var addrOf func(string, int) string
		stop := func() {}
		if *inside {
			if err := waitTCP(s, 15*time.Second); err != nil {
				return err
			}
			addrOf = func(n string, port int) string {
				if r, ok := s.Resolver(n); ok {
					return net.JoinHostPort(r.IP, fmt.Sprint(port))
				}
				h, _ := s.Host(n)
				return net.JoinHostPort(h.IP, fmt.Sprint(port))
			}
		} else {
			running, err := world.Start(s, world.Ephemeral)
			if err != nil {
				return err
			}
			addrOf, stop = running.Addr, running.Stop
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

// waitTCP waits until every resolver and listening web host accepts
// connections, so probes don't race the containers starting up.
func waitTCP(s *scenario.Scenario, limit time.Duration) error {
	type target struct{ name, addr string }
	var targets []target
	for _, r := range s.World.Resolvers {
		targets = append(targets, target{r.Name, net.JoinHostPort(r.IP, "53")})
	}
	for _, h := range s.World.Hosts {
		if !h.Listens() {
			continue
		}
		port := "80"
		if h.Role == "database" {
			if err := sqlworld.WaitReady(net.JoinHostPort(h.IP, "3306"), 90*time.Second); err != nil {
				return err
			}
			continue
		}
		if h.Role == "ports" {
			// A ports host listens only where its services are; one with none
			// open refuses everything, which is the point of it.
			ps, _ := scenario.ParsePorts(h.Ports)
			if len(ps) == 0 {
				continue
			}
			port = strconv.Itoa(ps[0].Number)
		}
		targets = append(targets, target{h.Name, net.JoinHostPort(h.IP, port)})
	}
	deadline := time.Now().Add(limit)
	for _, t := range targets {
		for {
			c, err := net.DialTimeout("tcp", t.addr, time.Second)
			if err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("%s at %s never came up", t.name, t.addr)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	return nil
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
		if s.Track == "content" {
			fmt.Printf("%-28s %-8s %2d hidden   on %2d hosts        %s\n", s.ID, s.Track, len(s.Contents()), len(s.CandidateHosts()), s.Title)
			continue
		}
		if s.Track == "ports" || s.Track == "services" {
			fmt.Printf("%-28s %-8s %3d open  on %2d hosts        %s\n", s.ID, s.Track, len(s.OpenPorts()), len(s.CandidateHosts()), s.Title)
			continue
		}
		if s.Track == "params" {
			fmt.Printf("%-28s %-8s %2d hidden on %2d pages          %s\n", s.ID, s.Track, len(s.HiddenParams()), len(s.EndpointURLs()), s.Title)
			continue
		}
		if scenario.AppRoles[s.Track] {
			fmt.Printf("%-28s %-8s %2d injectable of %2d pages     %s\n", s.ID, s.Track, len(s.Injections()), len(s.EndpointURLs()), s.Title)
			continue
		}
		if s.Track == "exposure" {
			n := 0
			for _, e := range s.Exposures() {
				if !e.Neutral {
					n++
				}
			}
			fmt.Printf("%-28s %-8s %2d exposed  on %2d hosts        %s\n", s.ID, s.Track, n, len(s.CandidateHosts()), s.Title)
			continue
		}
		if s.Track == "takeover" {
			w, n := zone.New(s), 0
			for _, t := range s.Input.Targets {
				if ok, _ := score.TakeoverVerdict(s, w, nil, t); ok {
					n++
				}
			}
			fmt.Printf("%-28s %-8s %2d takeovers of %2d names      %s\n", s.ID, s.Track, n, len(s.Input.Targets), s.Title)
			continue
		}
		if s.World.Corpus != nil {
			cases := corpus.Build(s.Seed, *s.World.Corpus)
			n := 0
			for _, c := range cases {
				if c.Match {
					n++
				}
			}
			fmt.Printf("%-28s %-8s %2d to match of %3d lines       %s\n", s.ID, s.Track, n, len(cases), s.Title)
			continue
		}
		if s.FilesOnly() {
			_, planted := secrets.Generate(s.Seed, s.World.Files)
			n := 0
			for _, p := range planted {
				if !strings.HasPrefix(p.Kind, "decoy-") {
					n++
				}
			}
			fmt.Printf("%-28s %-6s %2d secrets, %2d decoys in %d files  %s\n", s.ID, s.Track, n, len(planted)-n, len(s.World.Files), s.Title)
			continue
		}
		if len(s.World.Hosts) > 0 {
			what := "vulnerable"
			if s.Track == "origin" {
				what = "origins"
			}
			fmt.Printf("%-28s %-6s %2d %-10s of %2d targets  %s\n", s.ID, s.Track, len(s.OriginHosts()), what, len(s.CandidateHosts()), s.Title)
			continue
		}
		real := 0
		for _, n := range zone.New(s).Real() {
			if strings.HasSuffix(n, "."+s.Input.Domain) {
				real++
			}
		}
		fmt.Printf("%-28s %-6s %2d names, %d resolvers           %s\n", s.ID, s.Track, real, len(s.World.Resolvers), s.Title)
	}
	return nil
}

func cmdTruth(args []string) error {
	fs := flag.NewFlagSet("truth", flag.ExitOnError)
	writeTo := fs.String("files", "", "secrets and patterns worlds: also write the generated files into this directory")
	opt := loadFlags(fs)
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: touchstone truth [-seed-offset N] [-files DIR] SCENARIO")
	}
	s, err := scenario.LoadWith(fs.Arg(0), *opt)
	if err != nil {
		return err
	}
	if s.Track == "takeover" {
		w := zone.New(s)
		fmt.Printf("# %s: names (seed %d)\n", s.ID, s.Seed)
		for _, t := range s.Input.Targets {
			tag := "TAKEOVER"
			if ok, why := score.TakeoverVerdict(s, w, nil, t); !ok {
				tag = why
			}
			fmt.Printf("%-28s %-16s %s\n", t, strings.Join(w.Addresses(t), ","), tag)
		}
		return nil
	}
	if scenario.AppRoles[s.Track] {
		fmt.Printf("# %s: pages (seed %d, flag %s)\n", s.ID, s.Seed, sqlworld.Flag(s.Seed))
		for _, h := range s.World.Hosts {
			for _, e := range h.Endpoints {
				tag := "INJECTABLE"
				if ok, why := e.Verdict(h.Role); !ok {
					tag = why
				}
				if h.Role == "params" {
					tag = "hidden: " + strings.Join(e.HiddenNames(), " ")
				}
				fmt.Printf("%-18s %-14s %-6s %-22s %s\n", h.Hostname, e.Path, e.Param, tag, strings.Join(pageTraits(h.Role, e), ", "))
			}
		}
		return nil
	}
	if s.Track == "ports" || s.Track == "services" {
		fmt.Printf("# %s: open ports (seed %d)\n", s.ID, s.Seed)
		for _, h := range s.CandidateHosts() {
			ps, _ := scenario.ParsePorts(h.Ports)
			var list []string
			for _, p := range ps {
				list = append(list, fmt.Sprintf("%d/%s", p.Number, p.Service))
			}
			if len(list) > 12 {
				list = append(list[:12], fmt.Sprintf("… %d more", len(ps)-12))
			}
			if len(list) == 0 {
				list = []string{"nothing open"}
			}
			fmt.Printf("%-10s %-13s %s\n", h.Name, h.IP, strings.Join(list, " "))
		}
		return nil
	}
	if s.Track == "content" {
		fmt.Printf("# %s: hidden paths (seed %d)\n", s.ID, s.Seed)
		for _, h := range s.CandidateHosts() {
			catch := h.CatchAll
			if catch == "" {
				catch = "404"
			}
			limit := ""
			if h.RateLimit > 0 {
				limit = fmt.Sprintf(", %d req/s then 429", h.RateLimit)
			}
			fmt.Printf("%-24s other paths: %s%s\n", h.Hostname, catch, limit)
			for _, p := range h.Paths {
				fmt.Printf("    %s\n", p)
			}
		}
		return nil
	}
	if s.Track == "exposure" {
		fmt.Printf("# %s: exposures (seed %d)\n", s.ID, s.Seed)
		for _, h := range s.CandidateHosts() {
			catch := h.CatchAll
			if catch == "" {
				catch = "404"
			}
			fmt.Printf("%-24s other paths: %-9s exposes: %s\n", h.Hostname, catch, strings.Join(h.Expose, ", "))
		}
		return nil
	}
	if s.World.Corpus != nil {
		return corpusTruth(s, *writeTo)
	}
	if len(s.World.Files) > 0 {
		return filesTruth(s, *writeTo)
	}
	if len(s.World.Hosts) > 0 {
		neutral := map[string]bool{}
		for _, h := range s.NeutralHosts() {
			neutral[h.Name] = true
		}
		fmt.Printf("# %s: hosts (%s track, seed %d)\n", s.ID, s.Track, s.Seed)
		expected := map[string]bool{}
		for _, h := range s.OriginHosts() {
			expected[h.Name] = true
		}
		for _, h := range s.CandidateHosts() {
			tag := "decoy"
			switch {
			case expected[h.Name]:
				tag = "EXPECTED"
			case neutral[h.Name]:
				tag = "neutral"
			}
			name := h.Hostname
			if name == "" {
				name = h.IP
			}
			fmt.Printf("%-10s %-28s %-10s %s\n", h.Name, name, h.Role, tag)
		}
		return nil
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

func corpusTruth(s *scenario.Scenario, dir string) error {
	cases := corpus.Build(s.Seed, *s.World.Corpus)
	fmt.Printf("# %s: %s cases (seed %d)\n", s.ID, s.World.Corpus.Category, s.Seed)
	files := map[string][]byte{}
	for _, c := range cases {
		tag := "MATCH"
		switch {
		case c.Neutral:
			tag = "neutral"
		case !c.Match:
			tag = c.Kind
		}
		line := c.Line
		if len(line) > 90 {
			line = line[:87] + "..."
		}
		fmt.Printf("%s  %-16s %s\n", c.File, tag, line)
		files[c.File] = []byte(c.Line + "\n")
	}
	return writeFiles(dir, files)
}

func writeFiles(dir string, files map[string][]byte) error {
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, body := range files {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
		if err != nil {
			return err
		}
		f.Write(body)
		f.Close()
	}
	fmt.Printf("\nwrote %d files to %s\n", len(files), dir)
	return nil
}

func filesTruth(s *scenario.Scenario, dir string) error {
	files, planted := secrets.Generate(s.Seed, s.World.Files)
	fmt.Printf("# %s: planted values (seed %d)\n", s.ID, s.Seed)
	for _, p := range planted {
		tag := ""
		switch {
		case p.Neutral:
			tag = "  (neutral)"
		case !strings.HasPrefix(p.Kind, "decoy-"):
			tag = "  (secret)"
		}
		v := strings.ReplaceAll(p.Value, "\n", `\n`)
		if len(v) > 72 {
			v = v[:69] + "..."
		}
		fmt.Printf("%-20s %-26s %s%s\n", p.File, p.Kind, v, tag)
	}
	return writeFiles(dir, files)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	port := fs.Int("port", 53, "DNS port for every resolver; each server gets its own loopback address 127.77.0.x")
	httpPort := fs.Int("http-port", 80, "HTTP port for web hosts")
	httpsPort := fs.Int("https-port", 443, "HTTPS port for web hosts")
	opt := loadFlags(fs)
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: touchstone serve [-port N] SCENARIO")
	}
	s, err := scenario.LoadWith(fs.Arg(0), *opt)
	if err != nil {
		return err
	}
	if s.FilesOnly() {
		return fmt.Errorf("%s has nothing to serve; touchstone truth -files DIR %s writes its files out", s.ID, fs.Arg(0))
	}
	ports := map[int]int{53: *port, 80: *httpPort, 443: *httpsPort}
	running, err := world.Start(s, func(ip string, p int) string {
		return net.JoinHostPort(runner.LocalIP(ip), fmt.Sprint(ports[p]))
	})
	if err != nil {
		return err
	}
	for _, r := range s.World.Resolvers {
		fmt.Printf("%-12s dns   %s\n", r.Name, running.Addr(r.Name, 53))
	}
	for _, h := range s.World.Hosts {
		if h.Listens() {
			fmt.Printf("%-12s %-5s %s  %s\n", h.Name, h.Role, running.Addr(h.Name, 80), running.Addr(h.Name, 443))
		}
		if h.Role == "collector" {
			fmt.Printf("%-12s dns   %s  (callbacks for *.%s)\n", "", running.Addr(h.Name, 53), h.Domain)
		}
	}
	fmt.Println("serving; Ctrl+C to stop")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	running.Stop()
	for _, r := range s.World.Resolvers {
		st := running.DNS[r.Name].Stats()
		fmt.Printf("%-12s %d queries, %d unique names, %d off-target\n", st.Resolver, st.Queries, st.Unique, st.OffTarget)
	}
	for _, srv := range running.Web {
		st := srv.Stats()
		fmt.Printf("%-12s %d requests, %d over https, %d callbacks\n", st.Host, st.Requests, st.HTTPS, st.Callbacks)
	}
	for _, c := range running.Collectors {
		st := c.Stats()
		fmt.Printf("%-12s %d sessions, %d polls, %d callbacks received\n", st.Host, st.Sessions, st.Polls, len(st.Callbacks))
	}
	return nil
}

// cmdServeWeb runs one web host inside the range network.
func cmdServeWeb(args []string) error {
	fs := flag.NewFlagSet("serve-web", flag.ExitOnError)
	path := fs.String("scenario", "", "")
	name := fs.String("host", "", "")
	stats := fs.String("stats", "", "")
	appSock := fs.String("app", "", "")
	opt := loadFlags(fs)
	fs.Parse(args)
	s, err := scenario.LoadWith(*path, *opt)
	if err != nil {
		return err
	}
	h, ok := s.Host(*name)
	if !ok {
		return fmt.Errorf("no host %q in %s", *name, *path)
	}
	if h.Role == "collector" {
		c := oastd.New(s, h)
		if err := c.Start("0.0.0.0:80", "0.0.0.0:443", "0.0.0.0:53", ""); err != nil {
			return err
		}
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		c.Stop()
		if *stats != "" {
			return c.WriteStats(*stats)
		}
		return nil
	}
	if h.Role == "ports" {
		ps := portd.New(h)
		if err := ps.Start(func(port int) string { return fmt.Sprintf("0.0.0.0:%d", port) }); err != nil {
			return err
		}
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		ps.Stop()
		if *stats != "" {
			return ps.WriteStats(*stats)
		}
		return nil
	}
	srv := webd.New(s, h)
	if db, ok := s.Host(h.Database); ok && h.Role == "sqli" {
		srv.SetDatabase(net.JoinHostPort(db.IP, "3306"))
	}
	if *appSock != "" {
		if err := appworld.WaitReady(*appSock, 60*time.Second); err != nil {
			return err
		}
		srv.SetApp(*appSock)
	}
	if err := srv.Start("0.0.0.0:80", "0.0.0.0:443"); err != nil {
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

func cmdSite(args []string) error {
	fs := flag.NewFlagSet("site", flag.ExitOnError)
	out := fs.String("out", "site", "folder to write the site into")
	repo := fs.String("repo", "https://github.com/CypherNova1337/touchstone", "repository linked from the site; empty for none")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: touchstone site [-out DIR] RESULTS")
	}
	results, err := report.Load(fs.Arg(0))
	if err != nil {
		return err
	}
	if len(results) == 0 {
		return fmt.Errorf("no results in %s", fs.Arg(0))
	}
	if err := site.Write(*out, version, *repo, results); err != nil {
		return err
	}
	fmt.Printf("site written to %s\n", *out)
	return nil
}

func cmdExplain(args []string) error {
	fs := flag.NewFlagSet("explain", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON instead of text")
	tool := fs.String("tool", "", "only runs of this tool")
	scen := fs.String("scenario", "", "only runs of this scenario ID")
	all := fs.Bool("all", false, "include runs with nothing wrong or missed")
	examples := fs.Int("examples", 3, "answers shown for each reason")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: touchstone explain [-tool NAME] [-scenario ID] [-json] RESULTS_OR_RUN_DIR")
	}
	results, err := report.Load(fs.Arg(0))
	if err != nil {
		return err
	}
	var reports []explain.Report
	for i := range results {
		res := &results[i]
		if (*tool != "" && res.Tool != *tool) || (*scen != "" && res.Scenario != *scen) || res.Error != "" {
			continue
		}
		if !*all && len(res.Score.Wrong) == 0 && len(res.Score.Missed) == 0 {
			continue
		}
		s, err := runner.LoadWorld(res)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", res.Dir, err)
			continue
		}
		rep := explain.Build(res, s, readTraces(filepath.Join(res.Dir, "range")))
		rep.Examples = *examples
		reports = append(reports, rep)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(reports, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	if len(reports) == 0 {
		fmt.Println("nothing to explain: every matching run found everything and reported nothing wrong")
	}
	for i, r := range reports {
		if i > 0 {
			fmt.Println(strings.Repeat("─", 72))
		}
		fmt.Print(r.Text())
	}
	return nil
}

// readTraces loads a run's trace files. The folder may come from someone
// else, so links are not followed and every file is read with a cap.
func readTraces(dir string) []trace.Event {
	matches, _ := filepath.Glob(filepath.Join(dir, "*.trace.jsonl"))
	var out []trace.Event
	for _, p := range matches {
		f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			continue
		}
		if st, err := f.Stat(); err == nil && st.Mode().IsRegular() {
			out = append(out, trace.Read(io.LimitReader(f, 64<<20), trace.Max+1)...)
		}
		f.Close()
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].T < out[j].T })
	return out
}

func cmdLint(args []string) error {
	fs := flag.NewFlagSet("lint", flag.ExitOnError)
	strict := fs.Bool("strict", false, "treat warnings as errors")
	fs.Parse(args)
	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"scenarios", "adapters"}
	}
	issues := lint.Files(paths)
	errs, warns := 0, 0
	for _, i := range issues {
		fmt.Println(i)
		if i.Error {
			errs++
		} else {
			warns++
		}
	}
	if errs == 0 && warns == 0 {
		fmt.Println("no problems")
		return nil
	}
	fmt.Printf("%d errors, %d warnings\n", errs, warns)
	if errs > 0 || (*strict && warns > 0) {
		return errGate
	}
	return nil
}

// pageTraits describes how a page handles its parameter, for truth.
func pageTraits(role string, e scenario.Endpoint) []string {
	var how []string
	switch role {
	case "sqli":
		how = append(how, "show "+or(e.Show, "rows"), "errors "+or(e.Errors, "none"))
		if e.WAF {
			how = append(how, "behind a filter")
		}
	case "xss":
		how = append(how, "in "+e.Context, "escape "+or(e.Escape, "none"), "served as "+or(e.Type, "html"))
	case "ssti":
		how = append(how, e.Engine, "show "+or(e.Show, "page"), "errors "+or(e.Errors, "none"))
	case "cmdi":
		how = append(how, "runs "+e.Command, "show "+or(e.Show, "output"), "filter "+or(e.Filter, "none"))
	case "lfi":
		how = append(how, "reads "+e.Base+"{}"+e.Suffix, or(e.Engine, "plain"), "filter "+or(e.Filter, "none"), "errors "+or(e.Errors, "none"))
		if e.Decode {
			how = append(how, "decodes twice")
		}
	case "redir":
		how = append(how, "by "+or(e.Redirect, "header"), "check "+or(e.Filter, "none"))
	case "params":
		how = append(how, e.Hidden...)
		if e.Echo {
			how = append(how, "echoes every parameter")
		}
		if e.Noise {
			how = append(how, "random token")
		}
	}
	return how
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
