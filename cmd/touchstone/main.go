package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

// version is set from the tag in release builds (-ldflags "-X main.version=...").
// Without that, it comes from the version Go records in the binary: the
// tag for go install, or one made from the git commit for a checkout.
var version = ""

func init() {
	if version != "" {
		return
	}
	version = "dev"
	if bi, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(bi.Main.Version, "v") {
		version = strings.TrimPrefix(bi.Main.Version, "v")
	}
}

const usage = `touchstone %s: score recon tools against worlds with known answers

usage:
  touchstone run -tool ADAPTERS -scenario PATH [flags]   score tools; see "touchstone run -h"
  touchstone diff OLD_RESULTS NEW_RESULTS                show what got better or worse
  touchstone report RESULTS_DIR                          rebuild scorecards from results
  touchstone site [-out DIR] RESULTS_DIR                 build the static scorecard site
  touchstone explain [-tool NAME] RESULTS_DIR            show why each answer was wrong or missed
  touchstone list [PATH]                                 list scenarios
  touchstone selftest [PATH...]                          check scenarios behave as written
  touchstone lint [-strict] [PATH...]                    check scenario and adapter files
  touchstone truth SCENARIO                              print the answer key
  touchstone serve SCENARIO                              run a world's resolvers for manual testing
  touchstone version

PATH may be a file or a folder; folders are searched for .yaml files.

exit codes: 0 ok, 1 error, 3 a -fail-under gate or diff regression failed
`

// errGate means the run worked but a tool fell below a threshold.
var errGate = errors.New("quality gate failed")

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	cmds := map[string]func([]string) error{
		"run":       cmdRun,
		"diff":      cmdDiff,
		"report":    cmdReport,
		"site":      cmdSite,
		"explain":   cmdExplain,
		"lint":      cmdLint,
		"list":      cmdList,
		"selftest":  cmdSelftest,
		"truth":     cmdTruth,
		"serve":     cmdServe,
		"serve-dns": cmdServeDNS,
		"serve-web": cmdServeWeb,
	}
	name := os.Args[1]
	switch name {
	case "version", "-version", "--version":
		fmt.Println("touchstone", version)
		return
	case "help", "-h", "--help":
		fmt.Printf(usage, version)
		return
	}
	cmd, ok := cmds[name]
	if !ok {
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	if err := cmd(os.Args[2:]); err != nil {
		if errors.Is(err, errGate) {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func yamlFiles(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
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

func loadScenarios(paths []string, opt scenario.Options) ([]*scenario.Scenario, error) {
	files, err := yamlFiles(paths)
	if err != nil {
		return nil, err
	}
	var out []*scenario.Scenario
	for _, f := range files {
		s, err := scenario.LoadWith(f, opt)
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

// filterTrack keeps scenarios whose track is in the comma-separated list.
func filterTrack(in []*scenario.Scenario, tracks string) []*scenario.Scenario {
	if tracks == "" {
		return in
	}
	want := map[string]bool{}
	for _, t := range strings.Split(tracks, ",") {
		want[strings.TrimSpace(t)] = true
	}
	var out []*scenario.Scenario
	for _, s := range in {
		if want[s.Track] {
			out = append(out, s)
		}
	}
	return out
}
