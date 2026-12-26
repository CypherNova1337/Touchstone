package scenario

import (
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

type Scenario struct {
	ID          string  `yaml:"id"`
	Track       string  `yaml:"track"`
	Title       string  `yaml:"title"`
	Description string  `yaml:"description"`
	Seed        int64   `yaml:"seed"`
	Subnet      string  `yaml:"subnet"`
	World       World   `yaml:"world"`
	Input       Input   `yaml:"input"`
	Truth       Truth   `yaml:"truth"`
	Selftest    []Probe `yaml:"selftest"`

	Path     string   `yaml:"-"`
	Wordlist []string `yaml:"-"`
}

type World struct {
	Zones     []Zone     `yaml:"zones"`
	Resolvers []Resolver `yaml:"resolvers"`
}

type Zone struct {
	Name    string   `yaml:"name"`
	Records []Record `yaml:"records"`
}

type Record struct {
	Name   string   `yaml:"name"`
	Type   string   `yaml:"type"`
	Value  string   `yaml:"value"`
	Values []string `yaml:"values"` // with rotate: one is picked per answer
	Rotate bool     `yaml:"rotate"`
}

// Resolver behaviours combine freely, e.g. a flaky resolver that also hijacks NXDOMAIN.
type Resolver struct {
	Name     string  `yaml:"name"`
	IP       string  `yaml:"ip"`
	HijackIP string  `yaml:"hijack_ip"` // answer NXDOMAIN with this A record instead
	Drop     float64 `yaml:"drop"`      // fraction of queries silently dropped
	Servfail float64 `yaml:"servfail"`  // fraction answered with SERVFAIL
	QPS      int     `yaml:"qps"`       // above this rate, answer REFUSED
	TCPOnly  bool    `yaml:"tcp_only"`  // every UDP answer is truncated
	Trusted  bool    `yaml:"trusted"`   // listed in {trusted}; defaults to honest resolvers
}

type Input struct {
	Seeds     []string `yaml:"seeds"`
	Domain    string   `yaml:"domain"`
	Wordlist  string   `yaml:"wordlist"`
	Resolvers []string `yaml:"resolvers"` // resolver names; empty means all
}

type Truth struct {
	Expect []string `yaml:"expect"` // relative to the domain; empty means every real name
	Ignore []string `yaml:"ignore"` // real names that score neither way
}

type Probe struct {
	Query  string `yaml:"query"`
	Type   string `yaml:"type"`
	Via    string `yaml:"via"`
	Expect string `yaml:"expect"` // an IP, NXDOMAIN, NODATA, SERVFAIL, REFUSED, TRUNCATED or "any"
	Tries  int    `yaml:"tries"`
}

func (r Resolver) Honest() bool {
	return r.HijackIP == "" && r.Drop == 0 && r.Servfail == 0 && r.QPS == 0 && !r.TCPOnly
}

var randToken = regexp.MustCompile(`\{r([0-9])\}`)

// Options change a scenario as it loads.
type Options struct {
	SeedOffset int64  // added to the scenario's seed: new labels, same world shape
	Subnet     string // move every resolver into this subnet, keeping host numbers
}

// Load reads a scenario and replaces {r0}..{r9} in it and in its wordlist
// with labels derived from the seed, so answers can't be hard-coded.
func Load(path string) (*Scenario, error) { return LoadWith(path, Options{}) }

func LoadWith(path string, opt Options) (*Scenario, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var probe struct {
		Seed int64 `yaml:"seed"`
	}
	if err := yaml.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	labels := seedLabels(probe.Seed + opt.SeedOffset)
	text := randToken.ReplaceAllStringFunc(string(raw), func(m string) string {
		return labels[m[2]-'0']
	})

	s := &Scenario{}
	dec := yaml.NewDecoder(strings.NewReader(text))
	dec.KnownFields(true)
	if err := dec.Decode(s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s.Path = path
	s.Seed += opt.SeedOffset

	if s.Input.Wordlist != "" {
		wl := s.Input.Wordlist
		if !filepath.IsAbs(wl) {
			wl = filepath.Join(repoRoot(path), wl)
		}
		data, err := os.ReadFile(wl)
		if err != nil {
			return nil, fmt.Errorf("%s: wordlist: %w", path, err)
		}
		text := randToken.ReplaceAllStringFunc(string(data), func(m string) string {
			return labels[m[2]-'0']
		})
		for _, line := range strings.Split(text, "\n") {
			if w := strings.TrimSpace(line); w != "" && !strings.HasPrefix(w, "#") {
				s.Wordlist = append(s.Wordlist, strings.ToLower(w))
			}
		}
	}
	if err := s.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if opt.Subnet != "" {
		if err := s.remap(opt.Subnet); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return s, nil
}

// remap moves every resolver into another subnet of the same size, so
// several runs can share a Docker host without their networks overlapping.
func (s *Scenario) remap(to string) error {
	_, from, _ := net.ParseCIDR(s.Subnet)
	_, dst, err := net.ParseCIDR(to)
	if err != nil {
		return fmt.Errorf("subnet %q: %w", to, err)
	}
	fo, _ := from.Mask.Size()
	do, _ := dst.Mask.Size()
	if fo != do || from.IP.To4() == nil || dst.IP.To4() == nil {
		return fmt.Errorf("can only move %s into an IPv4 subnet of the same size, not %s", s.Subnet, to)
	}
	for i := range s.World.Resolvers {
		ip := net.ParseIP(s.World.Resolvers[i].IP).To4()
		out := make(net.IP, 4)
		for b := 0; b < 4; b++ {
			out[b] = dst.IP[b] | (ip[b] &^ from.Mask[b])
		}
		s.World.Resolvers[i].IP = out.String()
	}
	s.Subnet = dst.String()
	return nil
}

// RepoRoot walks up from the scenario to the folder holding lists/,
// so wordlist paths in scenarios are relative to the repository.
func RepoRoot(path string) string { return repoRoot(path) }

func repoRoot(path string) string {
	dir, _ := filepath.Abs(filepath.Dir(path))
	for d := dir; ; d = filepath.Dir(d) {
		if st, err := os.Stat(filepath.Join(d, "lists")); err == nil && st.IsDir() {
			return d
		}
		if filepath.Dir(d) == d {
			return dir
		}
	}
}

func seedLabels(seed int64) [10]string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	rng := rand.New(rand.NewSource(seed))
	var out [10]string
	for i := range out {
		b := make([]byte, 7)
		for j := range b {
			b[j] = letters[rng.Intn(len(letters))]
		}
		out[i] = string(b)
	}
	return out
}

func (s *Scenario) validate() error {
	if s.ID == "" {
		return fmt.Errorf("missing id")
	}
	if len(s.World.Zones) == 0 {
		return fmt.Errorf("no zones")
	}
	if s.Subnet == "" {
		s.Subnet = "10.77.0.0/24"
	}
	_, subnet, err := net.ParseCIDR(s.Subnet)
	if err != nil {
		return fmt.Errorf("subnet: %w", err)
	}
	for i := range s.World.Zones {
		z := &s.World.Zones[i]
		z.Name = Canon(z.Name)
		for j := range z.Records {
			r := &z.Records[j]
			r.Type = strings.ToUpper(r.Type)
			switch r.Type {
			case "A", "AAAA", "CNAME", "TXT":
			default:
				return fmt.Errorf("zone %s: record %q: unsupported type %q", z.Name, r.Name, r.Type)
			}
			if r.Value == "" && len(r.Values) == 0 {
				return fmt.Errorf("zone %s: record %q has no value", z.Name, r.Name)
			}
		}
	}
	if len(s.World.Resolvers) == 0 {
		return fmt.Errorf("no resolvers")
	}
	seen := map[string]bool{}
	for _, r := range s.World.Resolvers {
		ip := net.ParseIP(r.IP)
		if r.Name == "" || ip == nil || !subnet.Contains(ip) {
			return fmt.Errorf("resolver %q: needs a name and an IP inside %s", r.Name, s.Subnet)
		}
		if seen[r.Name] {
			return fmt.Errorf("resolver %q listed twice", r.Name)
		}
		seen[r.Name] = true
	}
	for _, n := range s.Input.Resolvers {
		if !seen[n] {
			return fmt.Errorf("input.resolvers: unknown resolver %q", n)
		}
	}
	if s.Input.Domain == "" {
		s.Input.Domain = s.World.Zones[0].Name
	}
	s.Input.Domain = Canon(s.Input.Domain)
	for _, p := range s.Selftest {
		if !seen[p.Via] {
			return fmt.Errorf("selftest %q: unknown resolver %q", p.Query, p.Via)
		}
	}
	return nil
}

// InputResolvers returns the resolvers handed to the tool.
func (s *Scenario) InputResolvers() []Resolver {
	if len(s.Input.Resolvers) == 0 {
		return s.World.Resolvers
	}
	var out []Resolver
	for _, n := range s.Input.Resolvers {
		for _, r := range s.World.Resolvers {
			if r.Name == n {
				out = append(out, r)
			}
		}
	}
	return out
}

// TrustedResolvers are marked trusted, or failing that, the honest ones.
func (s *Scenario) TrustedResolvers() []Resolver {
	var out []Resolver
	for _, r := range s.World.Resolvers {
		if r.Trusted {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		for _, r := range s.World.Resolvers {
			if r.Honest() {
				out = append(out, r)
			}
		}
	}
	return out
}

func (s *Scenario) Resolver(name string) (Resolver, bool) {
	for _, r := range s.World.Resolvers {
		if r.Name == name {
			return r, true
		}
	}
	return Resolver{}, false
}

// Canon lowercases a name and drops any trailing dot.
func Canon(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// Abs turns a name relative to the domain into a full name. "@" is the apex.
func Abs(rel, domain string) string {
	rel = Canon(rel)
	switch {
	case rel == "@" || rel == "":
		return domain
	case rel == domain || strings.HasSuffix(rel, "."+domain):
		return rel
	}
	return rel + "." + domain
}
