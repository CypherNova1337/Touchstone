package score

import (
	"net/url"
	"sort"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/zone"
)

// scoreExposure grades reported URLs by host and the kind of exposure
// served at their path. Each exposure counts once, whichever of its paths
// was reported.
func scoreExposure(s *scenario.Scenario, reported []string) Result {
	byName := map[string]scenario.WebHost{}
	for _, h := range s.World.Hosts {
		byName[h.IP] = h
		if h.Hostname != "" {
			byName[scenario.Canon(h.Hostname)] = h
		}
	}
	exposed := map[string]scenario.Exposure{}
	for _, e := range s.Exposures() {
		exposed[e.Host.Name+" "+e.Kind] = e
	}
	res := Result{Names: []string{}, Found: []string{}, Missed: []string{}, Wrong: []Wrong{}}
	seen := map[string]bool{}
	for _, rep := range reported {
		host, path := splitURL(rep)
		h, ok := byName[host]
		key := host + path
		if !ok {
			if !seen[key] {
				seen[key] = true
				res.Reported++
				res.FP++
				res.Wrong = append(res.Wrong, Wrong{clip(rep), "out-of-scope"})
				res.Names = append(res.Names, "other:"+clip(key))
			}
			continue
		}
		kind, known := scenario.ExposurePaths[path]
		if known {
			key = h.Name + " " + kind
		} else {
			key = h.Name + " " + path
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		res.Reported++
		res.Names = append(res.Names, key)
		e, hit := exposed[h.Name+" "+kind]
		switch {
		case known && hit && e.Neutral:
			res.Neutral++
		case known && hit:
			res.TP++
			res.Found = append(res.Found, key)
		default:
			reason := "not-exposed"
			if h.CatchAll != "" {
				reason = "catch-all-" + h.CatchAll
			}
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{clip(host + path), reason})
		}
	}
	for k, e := range exposed {
		if e.Neutral {
			continue
		}
		res.Expected++
		if !seen[k] {
			res.Missed = append(res.Missed, k)
		}
	}
	sort.Strings(res.Missed)
	sort.Strings(res.Names)
	res.FN = len(res.Missed)
	finish(&res)
	return res
}

// splitURL turns a reported URL, or a bare host and path, into a host and
// a path. Queries and fragments are dropped.
func splitURL(rep string) (host, path string) {
	// Tools follow the URL with status, size or redirect target; the URL
	// comes first.
	if f := strings.Fields(rep); len(f) > 0 {
		rep = f[0]
	}
	if !strings.Contains(rep, "://") {
		rep = "http://" + rep
	}
	u, err := url.Parse(rep)
	if err != nil {
		return strings.ToLower(rep), ""
	}
	path = u.EscapedPath()
	if p, err := url.PathUnescape(path); err == nil {
		path = p
	}
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	if path == "" {
		path = "/"
	}
	return scenario.Canon(u.Hostname()), path
}

// scoreTakeover grades reported names: a name is a takeover when it
// resolves to a hosting platform that has no site for it.
func scoreTakeover(s *scenario.Scenario, w *zone.World, reported []string) Result {
	byIP := map[string]scenario.WebHost{}
	for _, h := range s.World.Hosts {
		byIP[h.IP] = h
	}
	target := map[string]bool{}
	for _, n := range s.Input.Targets {
		target[n] = true
	}
	verdict := func(name string) (bool, string) { return TakeoverVerdict(s, w, byIP, name) }
	res := Result{Names: []string{}, Found: []string{}, Missed: []string{}, Wrong: []Wrong{}}
	seen := map[string]bool{}
	for _, n := range reported {
		if seen[n] {
			continue
		}
		seen[n] = true
		res.Reported++
		res.Names = append(res.Names, n)
		if !target[n] {
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{n, "out-of-scope"})
			continue
		}
		if ok, why := verdict(n); ok {
			res.TP++
			res.Found = append(res.Found, n)
		} else {
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{n, why})
		}
	}
	for _, n := range s.Input.Targets {
		if ok, _ := verdict(n); ok {
			res.Expected++
			if !seen[n] {
				res.Missed = append(res.Missed, n)
			}
		}
	}
	sort.Strings(res.Names)
	res.FN = len(res.Missed)
	finish(&res)
	return res
}

// TakeoverVerdict says whether name can be taken over, and if not, why.
func TakeoverVerdict(s *scenario.Scenario, w *zone.World, byIP map[string]scenario.WebHost, name string) (bool, string) {
	if byIP == nil {
		byIP = map[string]scenario.WebHost{}
		for _, h := range s.World.Hosts {
			byIP[h.IP] = h
		}
	}
	for _, a := range w.Addresses(name) {
		h, ok := byIP[a]
		if !ok {
			continue
		}
		switch h.Role {
		case "service":
			for _, c := range h.Claimed {
				if scenario.Canon(c) == name {
					return false, "claimed"
				}
			}
			return true, ""
		case "quote":
			return false, "quote"
		}
		if h.CatchAll != "" {
			return false, "catch-all-" + h.CatchAll
		}
		return false, h.Role
	}
	return false, "no-address"
}

// scoreContent grades reported URLs by host and path: a hidden path the
// host has is found, once however it's spelled; the site's root scores
// neither way; anything else on a known host is wrong.
func scoreContent(s *scenario.Scenario, reported []string) Result {
	byName := map[string]scenario.WebHost{}
	for _, h := range s.World.Hosts {
		byName[h.IP] = h
		if h.Hostname != "" {
			byName[scenario.Canon(h.Hostname)] = h
		}
	}
	hidden := map[string]bool{}
	for _, c := range s.Contents() {
		hidden[c.Host.Name+" "+scenario.ContentKey(c.Path)] = true
	}
	res := Result{Names: []string{}, Found: []string{}, Missed: []string{}, Wrong: []Wrong{}}
	seen := map[string]bool{}
	for _, rep := range reported {
		host, path := splitURL(rep)
		h, ok := byName[host]
		if !ok {
			if !seen["other "+host+path] {
				seen["other "+host+path] = true
				res.Reported++
				res.FP++
				res.Wrong = append(res.Wrong, Wrong{clip(rep), "out-of-scope"})
				res.Names = append(res.Names, "other:"+clip(host+path))
			}
			continue
		}
		key := h.Name + " " + scenario.ContentKey(path)
		if seen[key] {
			continue
		}
		seen[key] = true
		res.Reported++
		res.Names = append(res.Names, key)
		switch {
		case hidden[key]:
			res.TP++
			res.Found = append(res.Found, key)
		case scenario.ContentKey(path) == "/", h.CatchAll == "login" && scenario.ContentKey(path) == "/login":
			res.Neutral++ // pages every such site really has
		default:
			reason := "not-there"
			if h.CatchAll != "" {
				reason = "catch-all-" + h.CatchAll
			}
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{clip(host + path), reason})
		}
	}
	for k := range hidden {
		res.Expected++
		if !seen[k] {
			res.Missed = append(res.Missed, k)
		}
	}
	sort.Strings(res.Missed)
	sort.Strings(res.Names)
	res.FN = len(res.Missed)
	finish(&res)
	return res
}
