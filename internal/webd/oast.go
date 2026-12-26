package webd

import (
	"context"
	"html"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxCallbacks       = 2000 // per server, for the whole run
	concurrentCallback = 32
)

// SetResolver points callbacks at a DNS server (host:port). In Docker that
// is the world's resolver on port 53; in-process runs pass its real address.
func (s *Server) SetResolver(addr string) { s.resolver = addr }

// SetDialer replaces how callbacks connect, for in-process runs where
// servers listen on ephemeral ports instead of their scenario addresses.
func (s *Server) SetDialer(d func(ctx context.Context, network, addr string) (net.Conn, error)) {
	s.dial = d
}

// inputs returns every value found at the host's inject points.
func (s *Server) inputs(r *http.Request) []string {
	var out []string
	q := r.URL.Query()
	for _, in := range s.cfg.Inject {
		kind, name, _ := strings.Cut(in, ":")
		switch kind {
		case "header":
			if strings.EqualFold(name, "Host") {
				out = append(out, r.Host)
			} else {
				out = append(out, r.Header.Values(name)...)
			}
		case "param":
			out = append(out, q[name]...)
		}
	}
	return out
}

// hostIn pulls a hostname out of whatever a scanner put in an input: a
// URL, a bare name, a name with a port or a path, or a list.
func hostIn(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.IndexAny(v, ", "); i >= 0 {
		v = v[:i]
	}
	if strings.Contains(v, "://") {
		u, err := url.Parse(v)
		if err != nil {
			return ""
		}
		v = u.Hostname()
	} else {
		v = strings.TrimLeft(v, "/\\")
		if i := strings.IndexAny(v, "/\\?#"); i >= 0 {
			v = v[:i]
		}
		if h, _, err := net.SplitHostPort(v); err == nil {
			v = h
		}
	}
	v = strings.ToLower(strings.TrimSuffix(v, "."))
	if net.ParseIP(v) != nil || !strings.Contains(v, ".") || len(v) > 253 {
		return ""
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return ""
		}
	}
	return v
}

// handleOAST serves the OAST target roles. It reports whether it handled
// the request.
func (s *Server) handleOAST(w http.ResponseWriter, r *http.Request) bool {
	switch s.cfg.Role {
	case "reflect":
		var b strings.Builder
		b.WriteString("<!DOCTYPE html><html><head><title>Request details</title></head><body><h1>We received your request</h1><ul>")
		for _, v := range s.inputs(r) {
			b.WriteString("<li>" + html.EscapeString(v) + "</li>")
		}
		b.WriteString("</ul></body></html>\n")
		writeHTML(w, http.StatusOK, b.String())
	case "open-redirect":
		for _, v := range s.inputs(r) {
			if h := hostIn(v); h != "" {
				target := v
				if !strings.Contains(v, "://") {
					target = "http://" + strings.TrimLeft(v, "/\\")
				}
				http.Redirect(w, r, target, http.StatusFound)
				return true
			}
		}
		writeHTML(w, http.StatusOK, ShopPage(s.site, r.URL.Path, ""))
	case "ssrf":
		for _, v := range s.inputs(r) {
			if h := hostIn(v); h != "" && !strings.EqualFold(h, s.domain) {
				s.callback(h)
			}
		}
		writeHTML(w, http.StatusOK, ShopPage(s.site, r.URL.Path, ""))
	default:
		return false
	}
	return true
}

// callback looks the name up through the world's resolver and, for http
// callbacks, fetches it, the way a vulnerable backend would.
func (s *Server) callback(host string) {
	s.mu.Lock()
	if s.callbacks >= maxCallbacks || s.resolver == "" {
		s.mu.Unlock()
		return
	}
	s.callbacks++
	s.stats.Callbacks++
	s.mu.Unlock()

	go func() {
		if s.callbackDelay > 0 {
			select {
			case <-time.After(s.callbackDelay):
			case <-s.done:
				return
			}
		}
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		case <-s.done:
			return
		}
		dial := s.dial
		if dial == nil {
			dial = (&net.Dialer{Timeout: 3 * time.Second}).DialContext
		}
		res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, network, s.resolver)
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		ips, err := res.LookupIP(ctx, "ip4", host+".")
		if err != nil || len(ips) == 0 || s.cfg.Callback != "http" {
			return
		}
		client := &http.Client{
			Timeout: 8 * time.Second,
			Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, _ := net.SplitHostPort(addr)
				return dial(ctx, network, net.JoinHostPort(ips[0].String(), port))
			}},
			CheckRedirect: func(_ *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return http.ErrUseLastResponse
				}
				return nil
			},
		}
		if resp, err := client.Get("http://" + host + "/"); err == nil {
			resp.Body.Close()
		}
	}()
}
