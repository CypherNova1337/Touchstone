package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/CypherNova1337/touchstone/internal/adapter"
	"github.com/CypherNova1337/touchstone/internal/report"
	"github.com/CypherNova1337/touchstone/internal/runner"
	"github.com/CypherNova1337/touchstone/internal/scenario"
)

// Parallel docker runs each get a /24 from this range so their networks
// never overlap. Pick another with -subnet-pool if it clashes on your host.
const defaultPool = "10.201.0.0/16"

const reseedStep = 1000

type job struct {
	a       *adapter.Adapter
	path    string
	id      string
	track   string
	run     int
	seed    int64
	holdout string
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	tools := fs.String("tool", "", "adapter file(s) or folder, comma separated (required)")
	scen := fs.String("scenario", "scenarios", "scenario file(s) or folder, comma separated")
	track := fs.String("track", "", "only run scenarios from these tracks, comma separated")
	out := fs.String("out", "", "results folder (default results/<date-time>)")
	repeat := fs.Int("repeat", 1, "runs per tool and scenario")
	reseed := fs.Bool("reseed", false, "give every repeat new seeded labels, so answers can't be memorized")
	holdoutFile := fs.String("holdout", "", "file holding a secret key: every world gets a seed derived from it, which nobody without the key can predict")
	parallel := fs.Int("parallel", 1, "runs at the same time (docker mode only)")
	pool := fs.String("subnet-pool", defaultPool, "range that parallel runs take their /24 networks from")
	gate := fs.String("fail-under", "", "exit 3 if any tool is below these, e.g. precision=0.95,recall=0.8")
	local := fs.Bool("local", false, "run resolvers on loopback and the tool on this machine (not sealed; needs port 53)")
	base := fs.String("image", "debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c", "base image for the range and for tools without their own image")
	toolsDir := fs.String("tools-dir", "tools/bin", "folder of tool binaries, put on PATH for every tool")
	rangeBin := fs.String("range-binary", "", "linux build of touchstone for the range containers (default: this binary on linux)")
	quiet := fs.Bool("q", false, "only print the summary")
	fs.Parse(args)

	if *tools == "" {
		return fmt.Errorf("-tool is required")
	}
	if *repeat < 1 {
		*repeat = 1
	}
	if *parallel < 1 || *local {
		*parallel = 1
	}
	thresholds, err := parseGate(*gate)
	if err != nil {
		return err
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
	scens, err := loadScenarios(strings.Split(*scen, ","), scenario.Options{})
	if err != nil {
		return err
	}
	scens = filterTrack(scens, *track)
	if len(scens) == 0 {
		return fmt.Errorf("no scenarios in track %q", *track)
	}

	if *out == "" {
		*out = filepath.Join("results", time.Now().Format("2006-01-02_150405"))
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	if *rangeBin == "" && !*local {
		if runtime.GOOS != "linux" {
			return fmt.Errorf("on %s, build a linux copy (GOOS=linux CGO_ENABLED=0 go build ./cmd/touchstone) and pass it with -range-binary", runtime.GOOS)
		}
		*rangeBin, _ = os.Executable()
	}
	if !*local {
		if out, err := exec.Command("docker", "version", "--format", "{{.Server.Version}}").CombinedOutput(); err != nil {
			return fmt.Errorf("can't reach Docker (is the daemon running?): %s", strings.TrimSpace(string(out)))
		}
	}
	td, _ := filepath.Abs(*toolsDir)
	opts := runner.Options{Local: *local, BaseImage: *base, ToolsDir: td, RangeBinary: *rangeBin, OutDir: *out}

	var key []byte
	var keyID string
	if *holdoutFile != "" {
		if key, keyID, err = readHoldoutKey(*holdoutFile); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "holdout seeds from key %s\n", keyID)
	}
	var jobs []job
	for _, a := range ads {
		for _, s := range scens {
			if !a.Supports(s.Track) {
				continue
			}
			for r := 1; r <= *repeat; r++ {
				var off int64
				if key != nil {
					off = holdoutOffset(key, s.ID)
				}
				if *reseed {
					off += int64(r-1) * reseedStep
				}
				jobs = append(jobs, job{a: a, path: s.Path, id: s.ID, track: s.Track, run: r, seed: off, holdout: keyID})
			}
		}
	}
	if len(jobs) == 0 {
		return fmt.Errorf("no adapter supports the chosen scenarios")
	}

	subnets, err := carve(*pool, *parallel)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "touchstone %s: %d runs (%d tools, %d scenarios, %d each), %d at a time\n",
		version, len(jobs), len(ads), len(scens), *repeat, *parallel)

	var (
		mu      sync.Mutex
		results []runner.Result
		done    int
		wg      sync.WaitGroup
		queue   = make(chan job)
	)
	start := time.Now()
	for w := 0; w < *parallel; w++ {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			for j := range queue {
				subnet := ""
				if *parallel > 1 {
					subnet = subnets[slot]
				}
				r := runOne(j, opts, subnet)
				mu.Lock()
				done++
				if r != nil {
					results = append(results, *r)
				}
				if !*quiet {
					fmt.Fprintf(os.Stderr, "[%d/%d] %s\n", done, len(jobs), line(j, r))
				}
				mu.Unlock()
			}
		}(w)
	}
	for _, j := range jobs {
		queue <- j
	}
	close(queue)
	wg.Wait()

	card := report.Build(results)
	if err := report.Write(*out, card); err != nil {
		return err
	}
	printSummary(card)
	fmt.Fprintf(os.Stderr, "\n%d runs in %s. Scorecards: %s/scorecard.{md,html,json}\n",
		len(jobs), time.Since(start).Round(time.Second), *out)
	return checkGate(card, thresholds)
}

func runOne(j job, opts runner.Options, subnet string) *runner.Result {
	s, err := scenario.LoadWith(j.path, scenario.Options{SeedOffset: j.seed, Subnet: subnet})
	if err != nil {
		return &runner.Result{Tool: j.a.Name, Scenario: j.id, Track: j.track, Run: j.run, Error: err.Error()}
	}
	r, _ := runner.Run(j.a, s, opts, runner.Job{Run: j.run, SeedOffset: j.seed, Subnet: subnet, Holdout: j.holdout})
	return r
}

func line(j job, r *runner.Result) string {
	head := fmt.Sprintf("%s on %s", j.a.Name, j.id)
	if j.run > 1 || j.seed != 0 {
		head += fmt.Sprintf(" (run %d)", j.run)
	}
	if r == nil {
		return head + ": no result"
	}
	if r.Error != "" {
		return head + ": " + strings.SplitN(r.Error, "\n", 2)[0]
	}
	s := fmt.Sprintf("%s: found %d of %d, %d wrong, %.1fs", head, r.Score.TP, r.Score.Expected, r.Score.FP, r.Seconds)
	if r.Silent != "" {
		s += "  << silent failure: " + r.Silent
	}
	return s
}

func printSummary(c report.Card) {
	fmt.Fprintf(os.Stderr, "\n%-16s %9s %7s %6s %7s %7s\n", "tool", "precision", "recall", "f1", "wrong", "silent")
	for _, t := range c.Tools {
		fmt.Fprintf(os.Stderr, "%-16s %9s %7s %6.2f %7d %7d\n", trunc(t.Tool, 16), pctText(t.Precision), pctText(t.Recall), t.F1, t.FP, t.Silent)
	}
}

func pctText(v float64) string {
	if math.IsNaN(v) {
		return "-"
	}
	return fmt.Sprintf("%.0f%%", v*100)
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// carve splits pool into n /24 subnets.
func carve(pool string, n int) ([]string, error) {
	var a, b, c, d, bits int
	if _, err := fmt.Sscanf(pool, "%d.%d.%d.%d/%d", &a, &b, &c, &d, &bits); err != nil || bits > 24 || a > 255 || b > 255 {
		return nil, fmt.Errorf("-subnet-pool must be an IPv4 range of /24 or larger, got %q", pool)
	}
	if room := 1 << (24 - bits); n > room {
		return nil, fmt.Errorf("-subnet-pool %s only has room for %d parallel runs", pool, room)
	}
	out := make([]string, n)
	for i := range out {
		third := c + i
		out[i] = fmt.Sprintf("%d.%d.%d.0/24", a, b+third/256, third%256)
	}
	return out, nil
}

func parseGate(s string) (map[string]float64, error) {
	out := map[string]float64{}
	if s == "" {
		return out, nil
	}
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return nil, fmt.Errorf("-fail-under: want name=value, got %q", part)
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, fmt.Errorf("-fail-under %s: %w", k, err)
		}
		switch k {
		case "precision", "recall", "f1":
		default:
			return nil, fmt.Errorf("-fail-under: unknown metric %q (precision, recall, f1)", k)
		}
		out[k] = f
	}
	return out, nil
}

func checkGate(c report.Card, th map[string]float64) error {
	if len(th) == 0 {
		return nil
	}
	var fails []string
	for _, t := range c.Tools {
		vals := map[string]float64{"precision": t.Precision, "recall": t.Recall, "f1": t.F1}
		var names []string
		for k := range th {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			v := vals[k]
			if math.IsNaN(v) || v < th[k] {
				fails = append(fails, fmt.Sprintf("  %s: %s %s is below %.0f%%", t.Tool, k, pctText(v), th[k]*100))
			}
		}
	}
	if len(fails) == 0 {
		return nil
	}
	return fmt.Errorf("%w:\n%s", errGate, strings.Join(fails, "\n"))
}

// readHoldoutKey loads a holdout key and names it by a short fingerprint,
// which is all that ends up in results.
func readHoldoutKey(path string) ([]byte, string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, "", err
	}
	if st.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "warning: %s can be read by other users; chmod 600 it\n", path)
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	key = []byte(strings.TrimSpace(string(key)))
	if len(key) < 16 {
		return nil, "", fmt.Errorf("holdout key in %s is too short: use at least 16 random bytes", path)
	}
	sum := sha256.Sum256(append([]byte("touchstone holdout key "), key...))
	return key, hex.EncodeToString(sum[:6]), nil
}

// holdoutOffset is a world's seed offset under a holdout key: far above
// the offsets -reseed uses, and the same every time for the same key.
func holdoutOffset(key []byte, id string) int64 {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(id))
	v := binary.BigEndian.Uint64(m.Sum(nil))
	return 1<<32 + int64(v%(1<<40))*reseedStep
}
