package zone

import (
	"math/rand"
	"sort"
	"strings"
	"sync"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

type RR struct {
	Name   string // owner name as asked, not the wildcard
	Type   string
	Values []string
	Rotate bool
}

type Rcode int

const (
	NoError Rcode = iota
	NXDomain
)

// Answer is what an honest resolver would return.
type Answer struct {
	Rcode   Rcode
	Records []Answered
}

type Answered struct {
	Name  string
	Type  string
	Value string
}

// World holds every zone in a scenario. It is safe for concurrent use.
type World struct {
	zones []*zone
	mu    sync.Mutex
	rng   *rand.Rand
}

type zone struct {
	apex  string
	nodes map[string][]RR // owner name -> records, wildcard owners kept as "*.x"
	exist map[string]bool // every owner name and all its ancestors inside the zone
}

func New(s *scenario.Scenario) *World {
	w := &World{rng: rand.New(rand.NewSource(s.Seed + 1))}
	for _, z := range s.World.Zones {
		zz := &zone{apex: z.Name, nodes: map[string][]RR{}, exist: map[string]bool{z.Name: true}}
		for _, r := range z.Records {
			owner := scenario.Abs(r.Name, z.Name)
			vals := append([]string(nil), r.Values...)
			if r.Value != "" {
				vals = append([]string{r.Value}, vals...)
			}
			for i, v := range vals {
				if strings.HasPrefix(v, "@") {
					if h, ok := s.Host(v[1:]); ok {
						vals[i] = h.IP
					}
				}
			}
			if r.Type == "CNAME" {
				for i, v := range vals {
					if strings.HasSuffix(v, ".") {
						vals[i] = scenario.Canon(v)
					} else {
						vals[i] = scenario.Abs(v, z.Name)
					}
				}
			}
			zz.nodes[owner] = append(zz.nodes[owner], RR{Name: owner, Type: r.Type, Values: vals, Rotate: r.Rotate})
			for n := owner; n != z.Name && strings.HasSuffix(n, "."+z.Name); n = parent(n) {
				zz.exist[n] = true
			}
		}
		w.zones = append(w.zones, zz)
	}
	sort.Slice(w.zones, func(i, j int) bool { return len(w.zones[i].apex) > len(w.zones[j].apex) })
	return w
}

func parent(n string) string {
	if i := strings.IndexByte(n, '.'); i >= 0 {
		return n[i+1:]
	}
	return ""
}

func (w *World) zoneFor(name string) *zone {
	for _, z := range w.zones {
		if name == z.apex || strings.HasSuffix(name, "."+z.apex) {
			return z
		}
	}
	return nil
}

// Apex returns the zone that holds name, or "".
func (w *World) Apex(name string) string {
	if z := w.zoneFor(scenario.Canon(name)); z != nil {
		return z.apex
	}
	return ""
}

// lookup returns the records at name, synthesizing from a wildcard when
// the name doesn't exist (RFC 4592: the wildcard at the closest encloser).
func (z *zone) lookup(name string) (rrs []RR, exists bool, synthesized bool) {
	if z.exist[name] {
		return z.nodes[name], true, false
	}
	for enc := parent(name); enc != ""; enc = parent(enc) {
		if z.exist[enc] {
			wild := z.nodes["*."+enc]
			if wild == nil {
				return nil, false, false
			}
			out := make([]RR, len(wild))
			for i, r := range wild {
				r.Name = name
				out[i] = r
			}
			return out, true, true
		}
		if enc == z.apex {
			break
		}
	}
	return nil, false, false
}

func (w *World) pick(r RR) []string {
	if !r.Rotate || len(r.Values) < 2 {
		return r.Values
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return []string{r.Values[w.rng.Intn(len(r.Values))]}
}

// Resolve answers qtype for name the way a correct recursive resolver
// would, following CNAMEs inside the scenario's zones.
func (w *World) Resolve(name, qtype string) Answer {
	name = scenario.Canon(name)
	var out Answer
	for hops := 0; hops < 8; hops++ {
		z := w.zoneFor(name)
		if z == nil {
			out.Rcode = NXDomain
			return out
		}
		rrs, ok, _ := z.lookup(name)
		if !ok {
			out.Rcode = NXDomain
			return out
		}
		var cname *RR
		for i := range rrs {
			if rrs[i].Type == "CNAME" {
				cname = &rrs[i]
			}
		}
		if cname != nil && qtype != "CNAME" {
			target := cname.Values[0]
			out.Records = append(out.Records, Answered{Name: name, Type: "CNAME", Value: target})
			name = target
			continue
		}
		for _, r := range rrs {
			if r.Type == qtype {
				for _, v := range w.pick(r) {
					out.Records = append(out.Records, Answered{Name: name, Type: r.Type, Value: v})
				}
			}
		}
		return out
	}
	return out
}

// Addresses returns the A records name ends up at, or nil.
func (w *World) Addresses(name string) []string {
	var ips []string
	for _, r := range w.Resolve(name, "A").Records {
		if r.Type == "A" {
			ips = append(ips, r.Value)
		}
	}
	return ips
}

// Real lists names that exist on their own, not through a wildcard, and
// resolve to an address. These are the only names a tool should report.
func (w *World) Real() []string {
	var out []string
	for _, z := range w.zones {
		for name := range z.nodes {
			if strings.HasPrefix(name, "*.") {
				continue
			}
			if w.zoneFor(name) == z && len(w.resolveStable(name)) > 0 {
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (w *World) resolveStable(name string) []string {
	a := w.Resolve(name, "A")
	aaaa := w.Resolve(name, "AAAA")
	var v []string
	for _, r := range append(a.Records, aaaa.Records...) {
		if r.Type == "A" || r.Type == "AAAA" {
			v = append(v, r.Value)
		}
	}
	return v
}

// IsReal reports whether name exists on its own and resolves.
func (w *World) IsReal(name string) bool {
	name = scenario.Canon(name)
	z := w.zoneFor(name)
	if z == nil {
		return false
	}
	_, ok, synth := z.lookup(name)
	return ok && !synth && len(w.resolveStable(name)) > 0
}

// Exists reports whether name is in the zone on its own, with or without
// an address: a record owner or an empty non-terminal.
func (w *World) Exists(name string) bool {
	name = scenario.Canon(name)
	z := w.zoneFor(name)
	if z == nil {
		return false
	}
	_, ok, synth := z.lookup(name)
	return ok && !synth
}

// Wildcard reports whether name only resolves because of a wildcard.
func (w *World) Wildcard(name string) bool {
	name = scenario.Canon(name)
	z := w.zoneFor(name)
	if z == nil {
		return false
	}
	_, ok, synth := z.lookup(name)
	return ok && synth
}
