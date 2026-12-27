package adapter

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var (
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	// placeholderRe finds a {name} left over after expansion. Braces with
	// anything else inside, like a dict literal, belong to the command.
	placeholderRe = regexp.MustCompile(`\{[a-z_]+\}`)
)

// Format is the version of the adapter file format this Touchstone reads.
const Format = 1

type Adapter struct {
	Format   int      `yaml:"format"` // file format version; 1 when missing
	Name     string   `yaml:"name"`
	Version  string   `yaml:"version"`
	Homepage string   `yaml:"homepage"`
	Tracks   []string `yaml:"tracks"`
	Image    string   `yaml:"image"` // optional; otherwise the base image with tools/bin mounted
	Run      string   `yaml:"run"`
	Output   Output   `yaml:"output"`
	Timeout  string   `yaml:"timeout"`
	Reviewed bool     `yaml:"maintainer_reviewed"`
	Notes    string   `yaml:"notes"`

	Path string `yaml:"-"`
}

type Output struct {
	File   string `yaml:"file"`   // in {out}; empty means the tool's stdout
	Format string `yaml:"format"` // lines (first field of each line) or jsonl
	Field  string `yaml:"field"`  // jsonl key holding the hostname
}

func Load(path string) (*Adapter, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	a := &Adapter{}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(a); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	a.Path = path
	if a.Format > Format || a.Format < 0 {
		return nil, fmt.Errorf("%s: format %d isn't one this Touchstone reads (%d); upgrade Touchstone", path, a.Format, Format)
	}
	if a.Name == "" {
		a.Name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}
	if !nameRe.MatchString(a.Name) {
		return nil, fmt.Errorf("%s: name %q: use letters, digits and . _ + - (it becomes a folder name)", path, a.Name)
	}
	if strings.TrimSpace(a.Run) == "" {
		return nil, fmt.Errorf("%s: run is empty", path)
	}
	if f := a.Output.File; f != "" && (f != filepath.Base(f) || f == "." || f == ".." || strings.ContainsAny(f, `/\`)) {
		return nil, fmt.Errorf("%s: output file %q must be a plain file name inside {out}", path, f)
	}
	if strings.ContainsAny(a.Image, " \t\n;&|$`'\"") || strings.HasPrefix(a.Image, "-") {
		return nil, fmt.Errorf("%s: image %q is not a valid image reference", path, a.Image)
	}
	switch a.Output.Format {
	case "":
		a.Output.Format = "lines"
	case "lines":
	case "jsonl":
		if a.Output.Field == "" {
			return nil, fmt.Errorf("%s: jsonl output needs a field", path)
		}
	default:
		return nil, fmt.Errorf("%s: unknown output format %q", path, a.Output.Format)
	}
	return a, nil
}

func (a *Adapter) TimeoutOr(def time.Duration) time.Duration {
	if d, err := time.ParseDuration(a.Timeout); err == nil && d > 0 {
		return d
	}
	return def
}

func (a *Adapter) Supports(track string) bool {
	if len(a.Tracks) == 0 {
		return true
	}
	for _, t := range a.Tracks {
		if t == track {
			return true
		}
	}
	return false
}

// Expand fills {placeholders} in the run command.
func (a *Adapter) Expand(vars map[string]string) (string, error) {
	cmd := a.Run
	for k, v := range vars {
		cmd = strings.ReplaceAll(cmd, "{"+k+"}", v)
	}
	if m := placeholderRe.FindString(cmd); m != "" {
		return "", fmt.Errorf("%s: unknown placeholder %s", a.Name, m)
	}
	return strings.TrimSpace(cmd), nil
}
