package runner

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/CypherNova1337/touchstone/internal/adapter"
	"github.com/CypherNova1337/touchstone/internal/appworld"
	"github.com/CypherNova1337/touchstone/internal/corpus"
	"github.com/CypherNova1337/touchstone/internal/dnsd"
	"github.com/CypherNova1337/touchstone/internal/oastd"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/score"
	"github.com/CypherNova1337/touchstone/internal/secrets"
	"github.com/CypherNova1337/touchstone/internal/selftest"
	"github.com/CypherNova1337/touchstone/internal/sqlworld"
	"github.com/CypherNova1337/touchstone/internal/webd"
	"github.com/CypherNova1337/touchstone/internal/world"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

type Options struct {
	Local       bool
	BaseImage   string
	ToolsDir    string // host folder with tool binaries, mounted at /opt/tools
	RangeBinary string // linux build of touchstone for the range containers
	OutDir      string
	Log         io.Writer
}

// Job identifies one run of a tool on a scenario.
type Job struct {
	Run        int    // 1-based repeat number
	SeedOffset int64  // passed to scenario.LoadWith; the scenario given to Run must match
	Subnet     string // the run's own subnet in docker mode; empty keeps the scenario's
	Holdout    string // fingerprint of the holdout key the seed came from, if any
}

// ResultFormat is the version of result.json this Touchstone writes.
const ResultFormat = 1

type Result struct {
	Format       int            `json:"format"` // result.json version
	Tool         string         `json:"tool"`
	ToolVersion  string         `json:"tool_version"`
	Reviewed     bool           `json:"maintainer_reviewed"`
	Scenario     string         `json:"scenario"`
	Track        string         `json:"track"`
	Title        string         `json:"title"`
	Run          int            `json:"run"`
	Seed         int64          `json:"seed"`
	SeedOffset   int64          `json:"seed_offset"`
	Holdout      string         `json:"holdout_key,omitempty"`
	Subnet       string         `json:"subnet,omitempty"` // where the world was moved for this run
	ScenarioPath string         `json:"scenario_path"`
	Output       adapter.Output `json:"output"`
	Dir          string         `json:"-"`
	Mode         string         `json:"mode"`
	Command      string         `json:"command"`
	ExitCode     int            `json:"exit_code"`
	TimedOut     bool           `json:"timed_out"`
	Seconds      float64        `json:"seconds"`
	Silent       string         `json:"silent_failure,omitempty"`
	Queries      int            `json:"queries"`
	QueriesPerTP float64        `json:"queries_per_find"`
	OffTarget    int            `json:"off_target_queries"`
	Score        score.Result   `json:"score"`
	DNS          []dnsd.Stats   `json:"dns"`
	Web          []webd.Stats   `json:"web,omitempty"`
	Collector    *oastd.Stats   `json:"collector,omitempty"`
	Requests     int            `json:"http_requests"`
	Error        string         `json:"error,omitempty"`
	When         time.Time      `json:"when"`
}

const containerTools = "/opt/tools"

func (o *Options) logf(format string, args ...any) {
	if o.Log != nil {
		fmt.Fprintf(o.Log, format+"\n", args...)
	}
}

// Run scores one tool on one scenario and writes result.json next to the raw output.
func Run(a *adapter.Adapter, s *scenario.Scenario, o Options, j Job) (*Result, error) {
	if j.Run == 0 {
		j.Run = 1
	}
	dir := filepath.Join(o.OutDir, a.Name, strings.ReplaceAll(s.ID, "/", "_"), fmt.Sprintf("run-%d", j.Run))
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	for _, d := range []string{"in", "out", "range"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o777); err != nil {
			return nil, err
		}
	}
	// Tool containers may run as a non-root user and need to write here.
	os.Chmod(filepath.Join(dir, "out"), 0o777)
	os.Chmod(filepath.Join(dir, "range"), 0o777)

	res := &Result{
		Tool: a.Name, ToolVersion: a.Version, Reviewed: a.Reviewed,
		Scenario: s.ID, Track: s.Track, Title: s.Title, When: time.Now(),
		Format: ResultFormat, Run: j.Run, Seed: s.Seed, SeedOffset: j.SeedOffset, Holdout: j.Holdout, Subnet: j.Subnet, ScenarioPath: s.Path, Output: a.Output,
	}
	var err error
	if o.Local {
		res.Mode = "local"
		err = runLocal(a, s, o, dir, res)
	} else {
		res.Mode = "docker"
		err = runDocker(a, s, o, j, dir, res)
	}
	if err != nil {
		res.Error = err.Error()
	}
	finish(a, s, dir, res)
	b, _ := json.MarshalIndent(res, "", "  ")
	if werr := os.WriteFile(filepath.Join(dir, "result.json"), append(b, '\n'), 0o644); werr != nil && err == nil {
		err = werr
	}
	return res, err
}

func finish(a *adapter.Adapter, s *scenario.Scenario, dir string, res *Result) {
	if res.Error != "" && res.Command == "" {
		return
	}
	grade(s, dir, res)
	for _, st := range res.DNS {
		res.Queries += st.Queries
		res.OffTarget += st.OffTarget
	}
	for _, st := range res.Web {
		res.Requests += st.Requests
	}
	if res.Collector != nil {
		res.Requests += res.Collector.Sessions + res.Collector.Polls
	}
	if res.Score.TP > 0 {
		res.QueriesPerTP = float64(res.Queries+res.Requests) / float64(res.Score.TP)
	}
	switch {
	case res.Error != "":
	case !s.FilesOnly() && res.Queries+res.Requests == 0:
		res.Silent = "never contacted the range"
	case res.ExitCode == 0 && res.Score.Reported == 0 && res.Score.Expected > 0:
		res.Silent = "exited 0 with no results"
	}
}

func grade(s *scenario.Scenario, dir string, res *Result) {
	srcDir, name := dir, "stdout.txt"
	if res.Output.File != "" {
		srcDir, name = filepath.Join(dir, "out"), res.Output.File
	}
	var names []string
	if f, err := openOutput(srcDir, name); err == nil {
		if s.RawAnswers() {
			names = score.ParseValues(f, res.Output.Format, res.Output.Field)
		} else {
			names = score.Parse(f, res.Output.Format, res.Output.Field)
		}
		f.Close()
	} else if !os.IsNotExist(err) {
		res.Error = strings.TrimSpace(res.Error + "\nreading output: " + err.Error())
	}
	res.Score = score.Score(s, zone.New(s), names)
	res.QueriesPerTP = 0
	if res.Score.TP > 0 {
		res.QueriesPerTP = float64(res.Queries+res.Requests) / float64(res.Score.TP)
	}
}

// Rescore grades a finished run again from its saved output, using the
// scenario as it is on disk now. dir is the folder holding result.json.
func Rescore(dir string, res *Result) error {
	if res.ScenarioPath == "" {
		return fmt.Errorf("%s: result has no scenario path (made before 0.2.0)", dir)
	}
	// result.json may come from someone else: only follow paths that stay
	// inside the current folder, and only plain output file names.
	if p := filepath.Clean(res.ScenarioPath); filepath.IsAbs(p) || p == ".." || strings.HasPrefix(p, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%s: scenario path %q leaves the current folder; refusing to rescore", dir, res.ScenarioPath)
	}
	if f := res.Output.File; f != "" && f != filepath.Base(f) {
		return fmt.Errorf("%s: output file %q is not a plain file name; refusing to rescore", dir, f)
	}
	if res.Error != "" && res.Command == "" {
		return nil
	}
	s, err := LoadWorld(res)
	if err != nil {
		return err
	}
	grade(s, dir, res)
	b, _ := json.MarshalIndent(res, "", "  ")
	return os.WriteFile(filepath.Join(dir, "result.json"), append(b, '\n'), 0o644)
}

func writeInputs(s *scenario.Scenario, dir string, ipOf func(string) string) error {
	join := func(rs []scenario.Resolver) string {
		var b strings.Builder
		for _, r := range rs {
			b.WriteString(ipOf(r.IP) + "\n")
		}
		return b.String()
	}
	var cands, targets, hostnames strings.Builder
	for _, h := range s.CandidateHosts() {
		cands.WriteString(ipOf(h.IP) + "\n")
		path := h.Path
		if path == "" {
			path = "/"
		}
		where := ipOf(h.IP)
		if h.Hostname != "" {
			where = h.Hostname
		}
		targets.WriteString("http://" + where + path + "\n")
		if h.Hostname != "" {
			hostnames.WriteString(h.Hostname + "\n")
		}
	}
	if eps := s.EndpointURLs(); len(eps) > 0 {
		targets.Reset()
		for _, u := range eps {
			targets.WriteString(u + "\n")
		}
	}
	if len(s.Input.Targets) > 0 {
		targets.Reset()
		hostnames.Reset()
		for _, n := range s.Input.Targets {
			targets.WriteString("http://" + n + "/\n")
			hostnames.WriteString(n + "\n")
		}
	}
	files := map[string]string{
		"seeds.txt":      strings.Join(s.Input.Seeds, "\n") + "\n",
		"wordlist.txt":   strings.Join(s.Wordlist, "\n") + "\n",
		"resolvers.txt":  join(s.InputResolvers()),
		"trusted.txt":    join(s.TrustedResolvers()),
		"domain.txt":     s.Input.Domain + "\n",
		"candidates.txt": cands.String(),
		"targets.txt":    targets.String(),
		"hosts.txt":      hostnames.String(),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, "in", name), []byte(body), 0o644); err != nil {
			return err
		}
	}
	if s.World.Corpus != nil {
		if err := os.MkdirAll(filepath.Join(dir, "in", "files"), 0o755); err != nil {
			return err
		}
		for _, c := range corpus.Build(s.Seed, *s.World.Corpus) {
			if err := os.WriteFile(filepath.Join(dir, "in", "files", c.File), []byte(c.Line+"\n"), 0o644); err != nil {
				return err
			}
		}
	}
	if len(s.World.Files) > 0 {
		gen, _ := secrets.Generate(s.Seed, s.World.Files)
		if err := os.MkdirAll(filepath.Join(dir, "in", "files"), 0o755); err != nil {
			return err
		}
		for name, body := range gen {
			if err := os.WriteFile(filepath.Join(dir, "in", "files", name), body, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

func vars(s *scenario.Scenario, in, out, tools, firstResolver string) map[string]string {
	return map[string]string{
		"seeds":      in + "/seeds.txt",
		"wordlist":   in + "/wordlist.txt",
		"resolvers":  in + "/resolvers.txt",
		"trusted":    in + "/trusted.txt",
		"domain":     s.Input.Domain,
		"resolver":   firstResolver,
		"out":        out,
		"in":         in,
		"tools":      tools,
		"candidates": in + "/candidates.txt",
		"url":        "https://" + s.Input.Domain + "/",
		"targets":    in + "/targets.txt",
		"hosts":      in + "/hosts.txt",
		"collector":  collectorURL(s),
		"track":      s.Track,
		"files":      in + "/files",
		"category":   category(s),
	}
}

// ---- local mode --------------------------------------------------------

// LocalIP maps a scenario address onto loopback, keeping the last octet.
func LocalIP(ip string) string {
	p := net.ParseIP(ip).To4()
	if p == nil {
		return "127.77.0.1"
	}
	return fmt.Sprintf("127.77.0.%d", p[3])
}

func runLocal(a *adapter.Adapter, s *scenario.Scenario, o Options, dir string, res *Result) error {
	if len(s.World.Hosts) > 0 {
		return errors.New("worlds with web hosts need docker mode: their tools resolve the target through the world's own DNS")
	}
	running, err := world.Start(s, func(ip string, port int) string { return net.JoinHostPort(LocalIP(ip), fmt.Sprint(port)) })
	if err != nil {
		return fmt.Errorf("%w (local mode binds port 53 and needs root or CAP_NET_BIND_SERVICE)", err)
	}
	defer running.Stop()
	results, ok := selftest.Run(s, running.Addr)
	if !ok {
		return selftestError(results)
	}
	if err := writeInputs(s, dir, LocalIP); err != nil {
		return err
	}
	first := ""
	if tr := s.TrustedResolvers(); len(tr) > 0 {
		first = LocalIP(tr[0].IP)
	}
	v := vars(s, filepath.Join(dir, "in"), filepath.Join(dir, "out"), o.ToolsDir, first)
	for _, k := range []string{"seeds", "wordlist", "resolvers", "trusted", "out", "in", "tools", "candidates", "targets", "hosts", "files"} {
		v[k] = shellQuote(v[k])
	}
	cmdline, err := a.Expand(v)
	if err != nil {
		return err
	}
	res.Command = cmdline
	o.logf("  $ %s", cmdline)

	ctx, cancel := context.WithTimeout(context.Background(), a.TimeoutOr(10*time.Minute))
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", cmdline)
	cmd.Dir = filepath.Join(dir, "out")
	cmd.Env = append(os.Environ(), "PATH="+o.ToolsDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	runCmd(ctx, cmd, dir, res)

	for _, r := range s.World.Resolvers {
		res.DNS = append(res.DNS, running.DNS[r.Name].Stats())
	}
	return running.WriteTraces(filepath.Join(dir, "range"))
}

func runCmd(ctx context.Context, cmd *exec.Cmd, dir string, res *Result) {
	stdout, _ := createCapped(filepath.Join(dir, "stdout.txt"))
	stderr, _ := createCapped(filepath.Join(dir, "stderr.txt"))
	defer stdout.Close()
	defer stderr.Close()
	cmd.Stdout, cmd.Stderr = stdout, stderr
	start := time.Now()
	err := cmd.Run()
	res.Seconds = time.Since(start).Seconds()
	res.ExitCode = 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.ExitCode = ee.ExitCode()
	} else if err != nil {
		res.ExitCode = -1
	}
	if ctx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
	}
}

func selftestError(results []selftest.Result) error {
	var b strings.Builder
	b.WriteString("scenario self-test failed, tool not scored:")
	for _, r := range results {
		if !r.OK {
			b.WriteString("\n    " + r.String())
		}
	}
	return errors.New(b.String())
}

// ---- docker mode -------------------------------------------------------

func docker(args ...string) (string, error) {
	var out, errb bytes.Buffer
	cmd := exec.Command("docker", args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("docker %s: %v: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

func randID() string {
	b := make([]byte, 4)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func runDocker(a *adapter.Adapter, s *scenario.Scenario, o Options, j Job, dir string, res *Result) error {
	if s.FilesOnly() {
		return runFilesOnly(a, s, o, dir, res)
	}
	if o.RangeBinary == "" {
		return errors.New("no linux build of touchstone for the range (use -range-binary)")
	}
	root := scenario.RepoRoot(s.Path)
	absScenario, _ := filepath.Abs(s.Path)
	rel, err := filepath.Rel(root, absScenario)
	if err != nil {
		return err
	}
	absDir, _ := filepath.Abs(dir)
	bin, _ := filepath.Abs(o.RangeBinary)
	tools, _ := filepath.Abs(o.ToolsDir)

	netName := "touchstone-" + randID()
	createArgs := append([]string{"network", "create", "--subnet", s.Subnet}, networkOptions...)
	if _, err := docker(append(createArgs, netName)...); err != nil {
		return err
	}
	var containers []string
	defer func() {
		for _, c := range containers {
			docker("rm", "-f", c)
		}
		docker("network", "rm", netName)
	}()
	if internal, err := docker("network", "inspect", "-f", "{{.Internal}}", netName); err != nil || internal != "true" {
		return fmt.Errorf("network %s is not internal; refusing to run", netName)
	}
	if ip, err := hostOnSubnet(s.Subnet); err != nil || ip != "" {
		return fmt.Errorf("this machine has address %s on the run's network %s, so the tool could reach its services; refusing to run (Docker too old for inhibit_ipv4?)", ip, s.Subnet)
	}

	mounts := []string{
		"-v", bin + ":/usr/local/bin/touchstone:ro",
		"-v", root + ":/repo:ro",
		"-v", filepath.Join(absDir, "range") + ":/range",
	}
	for _, r := range s.World.Resolvers {
		name := netName + "-" + r.Name
		args := append([]string{"run", "-d", "--name", name, "--network", netName, "--ip", r.IP}, rangeHardening...)
		args = append(args, mounts...)
		args = append(args, o.BaseImage, "touchstone", "serve-dns",
			"-scenario", "/repo/"+filepath.ToSlash(rel), "-resolver", r.Name,
			"-listen", "0.0.0.0:53", "-stats", "/range/"+r.Name+".json")
		args = append(args, loadFlags(s, j)...)
		if _, err := docker(args...); err != nil {
			return err
		}
		containers = append(containers, name)
	}
	for _, h := range s.World.Hosts {
		if h.Role != "database" {
			continue
		}
		initDir := filepath.Join(absDir, "range", "db-"+h.Name)
		if err := sqlworld.WriteInit(initDir, s.Seed); err != nil {
			return err
		}
		name := netName + "-" + h.Name
		args := append([]string{"run", "-d", "--name", name, "--network", netName, "--ip", h.IP}, sqlworld.Args(initDir)...)
		if _, err := docker(args...); err != nil {
			return err
		}
		containers = append(containers, name)
	}
	pylib := ""
	for _, h := range s.World.Hosts {
		if h.Role != "ssti" && h.Role != "cmdi" {
			continue
		}
		if pylib == "" {
			if pylib, err = appworld.Pylib(); err != nil {
				return err
			}
		}
		appDir := filepath.Join(absDir, "range", "app-"+h.Name)
		if err := appworld.Prepare(appDir, s, h); err != nil {
			return err
		}
		name := netName + "-app-" + h.Name
		if _, err := docker(append([]string{"run", "-d", "--name", name}, appworld.Args(appDir, pylib)...)...); err != nil {
			return err
		}
		containers = append(containers, name)
	}
	for _, h := range s.World.Hosts {
		if h.Role == "dead" || h.Role == "database" {
			continue
		}
		name := netName + "-" + h.Name
		args := append([]string{"run", "-d", "--name", name, "--network", netName, "--ip", h.IP}, rangeHardening...)
		args = append(args, mounts...)
		args = append(args, o.BaseImage, "touchstone", "serve-web",
			"-scenario", "/repo/"+filepath.ToSlash(rel), "-host", h.Name, "-stats", "/range/web-"+h.Name+".json")
		if h.Role == "ssti" || h.Role == "cmdi" {
			args = append(args, "-app", "/range/app-"+h.Name+"/sock/app.sock")
		}
		args = append(args, loadFlags(s, j)...)
		if _, err := docker(args...); err != nil {
			return err
		}
		containers = append(containers, name)
	}

	args := append([]string{"run", "--rm", "--network", netName}, rangeHardening...)
	args = append(args, mounts...)
	args = append(args, o.BaseImage, "touchstone", "selftest", "-inside")
	args = append(args, loadFlags(s, j)...)
	args = append(args, "/repo/"+filepath.ToSlash(rel))
	out, err := docker(args...)
	if err != nil {
		return fmt.Errorf("scenario self-test failed, tool not scored:\n%s", indent(out+"\n"+err.Error()))
	}

	if err := writeInputs(s, dir, func(ip string) string { return ip }); err != nil {
		return err
	}
	first := s.TrustedResolvers()[0].IP
	cmdline, err := a.Expand(vars(s, "/in", "/out", containerTools, first))
	if err != nil {
		return err
	}
	res.Command = cmdline
	o.logf("  $ %s", cmdline)

	image := a.Image
	if image == "" {
		image = o.BaseImage
	}
	toolName := netName + "-tool"
	targs := []string{"run", "--rm", "--name", toolName, "--network", netName, "--dns", first,
		"-v", filepath.Join(absDir, "in") + ":/in:ro",
		"-v", filepath.Join(absDir, "out") + ":/out",
		"-v", tools + ":" + containerTools + ":ro",
		"-w", "/out",
		"-e", "PATH=" + containerTools + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	targs = append(targs, toolHardening...)
	targs = append(targs, "--entrypoint", "sh", image, "-c", cmdline)
	ctx, cancel := context.WithTimeout(context.Background(), a.TimeoutOr(10*time.Minute))
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", targs...)
	cmd.Cancel = func() error {
		docker("kill", toolName)
		return cmd.Process.Kill()
	}
	runCmd(ctx, cmd, dir, res)

	for _, r := range s.World.Resolvers {
		docker("stop", "-t", "5", netName+"-"+r.Name)
		var st dnsd.Stats
		if b, err := os.ReadFile(filepath.Join(dir, "range", r.Name+".json")); err == nil && json.Unmarshal(b, &st) == nil {
			res.DNS = append(res.DNS, st)
		}
	}
	for _, h := range s.World.Hosts {
		if h.Role == "dead" {
			continue
		}
		docker("stop", "-t", "5", netName+"-"+h.Name)
		b, err := os.ReadFile(filepath.Join(dir, "range", "web-"+h.Name+".json"))
		if err != nil {
			continue
		}
		if h.Role == "collector" {
			var st oastd.Stats
			if json.Unmarshal(b, &st) == nil {
				res.Collector = &st
			}
			continue
		}
		var st webd.Stats
		if json.Unmarshal(b, &st) == nil {
			res.Web = append(res.Web, st)
		}
	}
	return nil
}

func collectorURL(s *scenario.Scenario) string {
	if h, ok := s.Collector(); ok {
		return "http://" + h.Domain
	}
	return ""
}

// runFilesOnly runs a tool that only reads files: no range, and no network
// at all for the tool.
func runFilesOnly(a *adapter.Adapter, s *scenario.Scenario, o Options, dir string, res *Result) error {
	if results, ok := selftest.Run(s, nil); !ok {
		return selftestError(results)
	}
	if err := writeInputs(s, dir, func(ip string) string { return ip }); err != nil {
		return err
	}
	cmdline, err := a.Expand(vars(s, "/in", "/out", containerTools, ""))
	if err != nil {
		return err
	}
	res.Command = cmdline
	absDir, _ := filepath.Abs(dir)
	tools, _ := filepath.Abs(o.ToolsDir)
	image := a.Image
	if image == "" {
		image = o.BaseImage
	}
	toolName := "touchstone-" + randID() + "-tool"
	targs := []string{"run", "--rm", "--name", toolName, "--network", "none",
		"-v", filepath.Join(absDir, "in") + ":/in:ro",
		"-v", filepath.Join(absDir, "out") + ":/out",
		"-v", tools + ":" + containerTools + ":ro",
		"-w", "/out",
		"-e", "PATH=" + containerTools + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	targs = append(targs, toolHardening...)
	targs = append(targs, "--entrypoint", "sh", image, "-c", cmdline)
	ctx, cancel := context.WithTimeout(context.Background(), a.TimeoutOr(10*time.Minute))
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", targs...)
	cmd.Cancel = func() error {
		docker("kill", toolName)
		return cmd.Process.Kill()
	}
	runCmd(ctx, cmd, dir, res)
	return nil
}

func loadFlags(s *scenario.Scenario, j Job) []string {
	var f []string
	if j.SeedOffset != 0 {
		f = append(f, "-seed-offset", fmt.Sprint(j.SeedOffset))
	}
	if j.Subnet != "" {
		f = append(f, "-subnet", j.Subnet)
	}
	return f
}

func indent(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := range lines {
		lines[i] = "    " + lines[i]
	}
	return strings.Join(lines, "\n")
}

func category(s *scenario.Scenario) string {
	if s.World.Corpus == nil {
		return ""
	}
	return s.World.Corpus.Category
}

// LoadWorld loads a run's scenario as it was during the run: same seed,
// same subnet. The scenario path must stay inside the current folder,
// since result.json may come from someone else.
func LoadWorld(res *Result) (*scenario.Scenario, error) {
	if res.ScenarioPath == "" {
		return nil, fmt.Errorf("result has no scenario path (made before 0.2.0)")
	}
	if p := filepath.Clean(res.ScenarioPath); filepath.IsAbs(p) || p == ".." || strings.HasPrefix(p, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("scenario path %q leaves the current folder; refusing to load it", res.ScenarioPath)
	}
	return scenario.LoadWith(res.ScenarioPath, scenario.Options{SeedOffset: res.SeedOffset, Subnet: res.Subnet})
}

// Placeholders lists every {name} an adapter command may use.
func Placeholders() []string {
	var out []string
	for k := range vars(&scenario.Scenario{}, "/in", "/out", "/tools", "") {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
