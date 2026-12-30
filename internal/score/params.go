package score

import (
	"net/url"
	"sort"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

// scoreParams grades "URL param" answers for the injection tracks by
// host, page and parameter. A report without a parameter counts when the
// URL has only one.
func scoreParams(s *scenario.Scenario, reported []string) Result {
	byName := map[string]scenario.WebHost{}
	for _, h := range s.World.Hosts {
		byName[h.IP] = h
		if h.Hostname != "" {
			byName[scenario.Canon(h.Hostname)] = h
		}
	}
	res := Result{Names: []string{}, Found: []string{}, Missed: []string{}, Wrong: []Wrong{}}
	seen := map[string]bool{}
	for _, rep := range reported {
		f := strings.Fields(rep)
		if len(f) == 0 {
			continue
		}
		host, path := splitURL(f[0])
		param := ""
		if len(f) > 1 {
			param = f[1]
		} else if u, err := url.Parse(f[0]); err == nil && len(u.Query()) == 1 {
			for k := range u.Query() {
				param = k
			}
		}
		h, known := byName[host]
		key := host + " " + scenario.ContentKey(path) + " " + param
		if known {
			key = h.Name + " " + scenario.ContentKey(path) + " " + param
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		res.Reported++
		res.Names = append(res.Names, key)
		if !known {
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{clip(rep), "out-of-scope"})
			continue
		}
		var ep *scenario.Endpoint
		for i := range h.Endpoints {
			if scenario.ContentKey(h.Endpoints[i].Path) == scenario.ContentKey(path) {
				ep = &h.Endpoints[i]
			}
		}
		if ep == nil {
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{key, "no-such-page"})
			continue
		}
		if param == "" {
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{key, "parameter-not-named"})
			continue
		}
		if h.Role == "params" {
			if why := hiddenVerdict(ep, param); why != "" {
				res.FP++
				res.Wrong = append(res.Wrong, Wrong{key, why})
			} else {
				res.TP++
				res.Found = append(res.Found, key)
			}
			continue
		}
		if param != ep.Param {
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{key, "parameter-goes-nowhere"})
			continue
		}
		if ok, why := ep.Verdict(h.Role); ok {
			res.TP++
			res.Found = append(res.Found, key)
		} else {
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{key, why})
		}
	}
	var want []string
	for _, in := range s.Injections() {
		want = append(want, in.Host.Name+" "+scenario.ContentKey(in.Endpoint.Path)+" "+in.Endpoint.Param)
	}
	for _, hp := range s.HiddenParams() {
		want = append(want, hp.Host.Name+" "+scenario.ContentKey(hp.Endpoint.Path)+" "+hp.Name)
	}
	for _, k := range want {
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

// hiddenVerdict says why a parameter reported on a params page isn't one
// of its hidden ones, or "" if it is.
func hiddenVerdict(ep *scenario.Endpoint, param string) string {
	for _, n := range ep.HiddenNames() {
		if n == param {
			return ""
		}
	}
	if param == ep.Param {
		return "visible-parameter"
	}
	for _, x := range ep.Extra {
		if strings.SplitN(x, "=", 2)[0] == param {
			return "visible-parameter"
		}
	}
	if ep.Echo {
		return "echoes-everything"
	}
	return "not-read"
}
