package score

import (
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

// serviceNames maps what scanners call a service to the world's names.
var serviceNames = map[string]string{
	"ssh": "ssh", "openssh": "ssh",
	"ftp": "ftp", "vsftpd": "ftp",
	"smtp": "smtp", "smtps": "smtp", "submission": "smtp", "postfix": "smtp",
	"pop3": "pop3",
	"imap": "imap", "imaps": "imaps", "ssl/imap": "imaps",
	"http": "http", "http-alt": "http", "http-proxy": "http", "nginx": "http", "www": "http",
	"https": "https", "ssl/http": "https", "ssl|http": "https", "ssl|https": "https", "ssl|imap": "imaps", "http-ssl": "https", "https-alt": "https", "ssl/https": "https", "ssl/http-alt": "https",
	"redis": "redis",
	"mysql": "mysql",
}

func serviceName(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "?"))
	if n, ok := serviceNames[s]; ok {
		return n
	}
	return s
}

// splitHostPort reads "10.77.0.5:22", "host:22", "[::1]:22" or "10.77.0.5 22".
func splitHostPort(fields []string) (string, int, []string) {
	if len(fields) == 0 {
		return "", 0, nil
	}
	if h, p, err := net.SplitHostPort(fields[0]); err == nil {
		n, _ := strconv.Atoi(p)
		return scenario.Canon(h), n, fields[1:]
	}
	if len(fields) > 1 {
		if n, err := strconv.Atoi(strings.TrimSuffix(fields[1], "/tcp")); err == nil {
			return scenario.Canon(fields[0]), n, fields[2:]
		}
	}
	return scenario.Canon(fields[0]), 0, fields[1:]
}

// scorePorts grades "host:port" answers, and with services, "host:port
// service" answers, against the world's open ports.
func scorePorts(s *scenario.Scenario, reported []string, services bool) Result {
	byName := map[string]scenario.WebHost{}
	for _, h := range s.World.Hosts {
		byName[h.IP] = h
		if h.Hostname != "" {
			byName[scenario.Canon(h.Hostname)] = h
		}
	}
	open := map[string]string{} // "host port" -> service
	for _, p := range s.OpenPorts() {
		open[p.Host.Name+" "+strconv.Itoa(p.Number)] = p.Service
	}
	res := Result{Names: []string{}, Found: []string{}, Missed: []string{}, Wrong: []Wrong{}}
	seen := map[string]bool{}
	for _, rep := range reported {
		host, port, rest := splitHostPort(strings.Fields(rep))
		h, known := byName[host]
		key := host + " " + strconv.Itoa(port)
		if known {
			key = h.Name + " " + strconv.Itoa(port)
		}
		if port == 0 || seen[key] {
			continue
		}
		seen[key] = true
		res.Reported++
		res.Names = append(res.Names, key)
		svc, isOpen := open[key]
		switch {
		case !known:
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{clip(rep), "out-of-scope"})
		case !isOpen:
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{key, "closed"})
		case !services:
			res.TP++
			res.Found = append(res.Found, key)
		case svc == "tcp":
			res.Neutral++ // nothing to identify
		case len(rest) > 0 && serviceName(rest[0]) == svc:
			res.TP++
			res.Found = append(res.Found, key+" "+svc)
		default:
			said := "nothing"
			if len(rest) > 0 {
				said = rest[0]
			}
			res.FP++
			res.Wrong = append(res.Wrong, Wrong{key + " " + said, "is-" + svc})
		}
	}
	for k, svc := range open {
		if services && svc == "tcp" {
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
