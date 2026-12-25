package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/CypherNova1337/touchstone/internal/adapter"
	"github.com/CypherNova1337/touchstone/internal/dnsd"
	"github.com/CypherNova1337/touchstone/internal/report"
	"github.com/CypherNova1337/touchstone/internal/runner"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/selftest"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

const version = "0.1.0"

const usage = `touchstone %s: score recon tools against worlds with known answers

usage:
  touchstone run -tool ADAPTER[,ADAPTER] -scenario PATH [flags]
  touchstone selftest [PATH...]        check that scenarios behave as written
  touchstone truth SCENARIO            list the names a tool should find
  touchstone serve SCENARIO            run a scenario's resolvers for manual testing
  touchstone report RESULTS_DIR        write scorecard.md from a results folder
  touchstone version

PATH may be a file or a folder; folders are searched for .yaml files.
Run "touchstone run -h" for run flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = cmdRun(os.Args[2:])
	case "selftest":
		err = cmdSelftest(os.Args[2:])
	case "truth":
		err = cmdTruth(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "serve-dns":
		err = cmdServeDNS(os.Args[2:])
	case "report":
		err = cmdReport(os.Args[2:])
	case "version", "-version", "--version":
		fmt.Println("touchstone", version)
	case "-h", "--help", "help":
		fmt.Printf(usage, version)
	default:
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func yamlFiles(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			out = append(out, p)
			continue
		}
		filepath.Walk(p, func(f string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && (strings.HasSuffix(f, ".yaml") || strings.HasSuffix(f, ".yml")) {
				out = append(out, f)
			}
			return nil
		})
	}
	sort.Strings(out)
	return out, nil
}

func loadScenarios(paths []string) ([]*scenario.Scenario, error) {
	files, err := yamlFiles(paths)
	if err != nil {
		return nil, err
	}
	var out []*scenario.Scenario
	for _, f := range files {
		s, err := scenario.Load(f)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no scenarios found in %s", strings.Join(paths, ", "))
	}
	return out, nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	tools := fs.String("tool", "", "adapter file(s) or folder, comma separated")
	scen := fs.String("scenario", "scenarios", "scenario file or folder")
	out := fs.String("out", "", "results folder (default results/<date-time>)")
	local := fs.Bool("local", false, "run resolvers on loopback and the tool on this machine (not sealed; needs port 53)")
	base := fs.String("image", "debian:bookworm-slim", "base image for the range and for tools without their own image")
	toolsDir := fs.String("tools-dir", "tools/bin", "folder of tool binaries, put on PATH for every tool")
	rangeBin := fs.String("range-binary", "", "linux build of touchstone for the range containers (default: this binary on linux)")
	fs.Parse(args)
	if *tools == "" {
		return fmt.Errorf("-tool is required")
	}

	adFiles, err := yamlFiles(strings.Split(*tools, ","))
	if err != nil {
		return err
	}
	var ads []*adapter.Adapter
	for _, f := range adFiles {
		a, err := adapter.Load(f)
		if err != nil {
			return err
		}
		ads = append(ads, a)
	}
	scens, err := loadScenarios([]string{*scen})
	if err != nil {
		return err
	}
	if *out == "" {
		*out = filepath.Join("results", time.Now().Format("2006-01-02_150405"))
	}
	if *rangeBin == "" && !*local {
		if runtime.GOOS != "linux" {
			return fmt.Errorf("on %s, build a linux copy (GOOS=linux go build ./cmd/touchstone) and pass it with -range-binary", runtime.GOOS)
		}
		*rangeBin, _ = os.Executable()
	}
	td, _ := filepath.Abs(*toolsDir)
	opts := runner.Options{Local: *local, BaseImage: *base, ToolsDir: td, RangeBinary: *rangeBin, OutDir: *out, Log: os.Stderr}

	var all []runner.Result
	for _, a := range ads {
		for _, s := range scens {
			if !a.Supports(s.Track) {
				continue
			}
			fmt.Fprintf(os.Stderr, "%s on %s\n", a.Name, s.ID)
			r, err := runner.Run(a, s, opts)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  %v\n", err)
			}
			if r != nil {
				fmt.Fprintf(os.Stderr, "  found %d of %d, %d wrong, %.1fs%s\n", r.Score.TP, r.Score.Expected, r.Score.FP, r.Seconds, silentNote(r))
				all = append(all, *r)
			}
		}
	}
	md := report.Markdown(all)
	path := filepath.Join(*out, "scorecard.md")
	if err := os.WriteFile(path, []byte(md), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\nscorecard: %s\n", path)
	return nil
}

func silentNote(r *runner.Result) string {
	if r.Silent != "" {
		return "  << silent failure: " + r.Silent
	}
	return ""
}

func cmdSelftest(args []string) error {
	fs := flag.NewFlagSet("selftest", flag.ExitOnError)
	inside := fs.Bool("inside", false, "probe resolvers at their scenario addresses (used inside the range network)")
	fs.Parse(args)
	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"scenarios"}
	}
	scens, err := loadScenarios(paths)
	if err != nil {
		return err
	}
	failed := 0
	for _, s := range scens {
		var addrOf func(string) string
		var stop func()
		if *inside {
			if err := waitTCP(s, 15*time.Second); err != nil {
				return err
			}
			addrOf = func(n string) string { r, _ := s.Resolver(n); return net.JoinHostPort(r.IP, "53") }
			stop = func() {}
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

func cmdTruth(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: touchstone truth SCENARIO")
	}
	s, err := scenario.Load(args[0])
	if err != nil {
		return err
	}
	w := zone.New(s)
	seeds := map[string]bool{}
	for _, n := range s.Input.Seeds {
		seeds[scenario.Canon(n)] = true
	}
	fmt.Printf("# %s: names that exist (%s)\n", s.ID, s.Input.Domain)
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
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: touchstone serve [-port N] SCENARIO")
	}
	s, err := scenario.Load(fs.Arg(0))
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
		fmt.Printf("%-12s %d queries, %d unique names\n", st.Resolver, st.Queries, st.Unique)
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
	fs.Parse(args)
	s, err := scenario.Load(*path)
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
	if len(args) != 1 {
		return fmt.Errorf("usage: touchstone report RESULTS_DIR")
	}
	results, err := report.Load(args[0])
	if err != nil {
		return err
	}
	if len(results) == 0 {
		return fmt.Errorf("no result.json files under %s", args[0])
	}
	path := filepath.Join(args[0], "scorecard.md")
	if err := os.WriteFile(path, []byte(report.Markdown(results)), 0o644); err != nil {
		return err
	}
	fmt.Println(path)
	return nil
}
