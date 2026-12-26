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
	"strings"
	"time"

	"github.com/CypherNova1337/touchstone/internal/adapter"
	"github.com/CypherNova1337/touchstone/internal/dnsd"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/score"
	"github.com/CypherNova1337/touchstone/internal/selftest"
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
}

type Result struct {
	Tool         string         `json:"tool"`
	ToolVersion  string         `json:"tool_version"`
	Reviewed     bool           `json:"maintainer_reviewed"`
	Scenario     string         `json:"scenario"`
	Track        string         `json:"track"`
	Title        string         `json:"title"`
	Run          int            `json:"run"`
	Seed         int64          `json:"seed"`
	SeedOffset   int64          `json:"seed_offset"`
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
		Run: j.Run, Seed: s.Seed, SeedOffset: j.SeedOffset, ScenarioPath: s.Path, Output: a.Output,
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
	if res.Score.TP > 0 {
		res.QueriesPerTP = float64(res.Queries) / float64(res.Score.TP)
	}
	switch {
	case res.Error != "":
	case res.Queries == 0:
		res.Silent = "never queried the range"
	case res.ExitCode == 0 && res.Score.Reported == 0 && res.Score.Expected > 0:
		res.Silent = "exited 0 with no results"
	}
}

func grade(s *scenario.Scenario, dir string, res *Result) {
	src := filepath.Join(dir, "stdout.txt")
	if res.Output.File != "" {
		src = filepath.Join(dir, "out", res.Output.File)
	}
	var names []string
	if f, err := os.Open(src); err == nil {
		names = score.Parse(f, res.Output.Format, res.Output.Field)
		f.Close()
	}
	res.Score = score.Score(s, zone.New(s), names)
	res.QueriesPerTP = 0
	if res.Score.TP > 0 {
		res.QueriesPerTP = float64(res.Queries) / float64(res.Score.TP)
	}
}

// Rescore grades a finished run again from its saved output, using the
// scenario as it is on disk now. dir is the folder holding result.json.
func Rescore(dir string, res *Result) error {
	if res.ScenarioPath == "" {
		return fmt.Errorf("%s: result has no scenario path (made before 0.2.0)", dir)
	}
	if res.Error != "" && res.Command == "" {
		return nil
	}
	s, err := scenario.LoadWith(res.ScenarioPath, scenario.Options{SeedOffset: res.SeedOffset})
	if err != nil {
		return err
	}
	grade(s, dir, res)
	b, _ := json.MarshalIndent(res, "", "  ")
	return os.WriteFile(filepath.Join(dir, "result.json"), append(b, '\n'), 0o644)
}

func writeInputs(s *scenario.Scenario, dir string, ipOf func(scenario.Resolver) string) error {
	join := func(rs []scenario.Resolver) string {
		var b strings.Builder
		for _, r := range rs {
			b.WriteString(ipOf(r) + "\n")
		}
		return b.String()
	}
	files := map[string]string{
		"seeds.txt":     strings.Join(s.Input.Seeds, "\n") + "\n",
		"wordlist.txt":  strings.Join(s.Wordlist, "\n") + "\n",
		"resolvers.txt": join(s.InputResolvers()),
		"trusted.txt":   join(s.TrustedResolvers()),
		"domain.txt":    s.Input.Domain + "\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, "in", name), []byte(body), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func vars(s *scenario.Scenario, in, out, tools, firstResolver string) map[string]string {
	return map[string]string{
		"seeds":     in + "/seeds.txt",
		"wordlist":  in + "/wordlist.txt",
		"resolvers": in + "/resolvers.txt",
		"trusted":   in + "/trusted.txt",
		"domain":    s.Input.Domain,
		"resolver":  firstResolver,
		"out":       out,
		"in":        in,
		"tools":     tools,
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
	world := zone.New(s)
	servers := map[string]*dnsd.Server{}
	defer func() {
		for _, srv := range servers {
			srv.Stop()
		}
	}()
	for _, r := range s.World.Resolvers {
		srv := dnsd.New(s, r, world)
		if err := srv.Start(LocalIP(r.IP) + ":53"); err != nil {
			return fmt.Errorf("resolver %s: %w (local mode binds port 53 and needs root or CAP_NET_BIND_SERVICE)", r.Name, err)
		}
		servers[r.Name] = srv
	}
	results, ok := selftest.Run(s, func(n string) string { return servers[n].Addr() })
	if !ok {
		return selftestError(results)
	}
	if err := writeInputs(s, dir, func(r scenario.Resolver) string { return LocalIP(r.IP) }); err != nil {
		return err
	}
	first := LocalIP(s.TrustedResolvers()[0].IP)
	cmdline, err := a.Expand(vars(s, filepath.Join(dir, "in"), filepath.Join(dir, "out"), o.ToolsDir, first))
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
		res.DNS = append(res.DNS, servers[r.Name].Stats())
	}
	return nil
}

func runCmd(ctx context.Context, cmd *exec.Cmd, dir string, res *Result) {
	stdout, _ := os.Create(filepath.Join(dir, "stdout.txt"))
	stderr, _ := os.Create(filepath.Join(dir, "stderr.txt"))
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
	if _, err := docker("network", "create", "--internal", "--subnet", s.Subnet, netName); err != nil {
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

	mounts := []string{
		"-v", bin + ":/usr/local/bin/touchstone:ro",
		"-v", root + ":/repo:ro",
		"-v", filepath.Join(absDir, "range") + ":/range",
	}
	for _, r := range s.World.Resolvers {
		name := netName + "-" + r.Name
		args := append([]string{"run", "-d", "--name", name, "--network", netName, "--ip", r.IP}, mounts...)
		args = append(args, o.BaseImage, "touchstone", "serve-dns",
			"-scenario", "/repo/"+filepath.ToSlash(rel), "-resolver", r.Name,
			"-listen", "0.0.0.0:53", "-stats", "/range/"+r.Name+".json")
		args = append(args, loadFlags(s, j)...)
		if _, err := docker(args...); err != nil {
			return err
		}
		containers = append(containers, name)
	}

	args := append([]string{"run", "--rm", "--network", netName}, mounts...)
	args = append(args, o.BaseImage, "touchstone", "selftest", "-inside")
	args = append(args, loadFlags(s, j)...)
	args = append(args, "/repo/"+filepath.ToSlash(rel))
	out, err := docker(args...)
	if err != nil {
		return fmt.Errorf("scenario self-test failed, tool not scored:\n%s", indent(out+"\n"+err.Error()))
	}

	if err := writeInputs(s, dir, func(r scenario.Resolver) string { return r.IP }); err != nil {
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
		"-e", "PATH=" + containerTools + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"--cpus", "2", "--memory", "2g",
		"--entrypoint", "sh", image, "-c", cmdline}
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
