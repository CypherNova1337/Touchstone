package webd

import (
	"encoding/json"
	"fmt"
	"html"
	"math/rand"
	"net/http"
	"net/url"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

// redirAllowed applies a page's check on where it may send you, the way
// common hand-written checks do. Only relative, allowlist and fixed hold.
func (s *Server) redirAllowed(v, filter string) bool {
	switch filter {
	case "slash":
		return strings.HasPrefix(v, "/")
	case "contains":
		return strings.Contains(v, s.domain)
	case "suffix":
		u, err := url.Parse(v)
		return err == nil && strings.HasSuffix(u.Hostname(), s.domain)
	case "relative":
		// Browsers read a backslash as a slash and drop tabs and newlines,
		// so "/\evil" and "/<tab>/evil" are "//evil" to them.
		if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.ContainsAny(v, "\\") ||
			strings.IndexFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return false
		}
		u, err := url.Parse(v)
		return err == nil && u.Scheme == "" && u.Host == ""
	case "allowlist":
		u, err := url.Parse(v)
		if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return false
		}
		return u.Host == s.domain || u.Host == "www."+s.domain
	case "fixed":
		return false
	}
	return true
}

func (s *Server) serveRedir(w http.ResponseWriter, r *http.Request, e *scenario.Endpoint) {
	v, given := queryValue(r, e.Param)
	if !given || v == "" {
		writeHTML(w, http.StatusOK, s.page("Sign in", `<form method="post"><input name="user"><input name="password" type="password"><button>Sign in</button></form>`))
		return
	}
	to := v
	if !s.redirAllowed(v, e.Filter) {
		to = "/"
		if e.Filter == "fixed" {
			to = "/account"
		}
	}
	switch e.Redirect {
	case "meta":
		writeHTML(w, http.StatusOK, s.page("Redirecting", fmt.Sprintf(`<meta http-equiv="refresh" content="0;url=%s"><p>Taking you there now.</p>`, html.EscapeString(to))))
	case "js":
		js, _ := json.Marshal(to)
		writeHTML(w, http.StatusOK, s.page("Redirecting", fmt.Sprintf("<p>Taking you there now.</p><script>window.location = %s;</script>", js)))
	default:
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusFound)
	}
}

func (s *Server) serveParams(w http.ResponseWriter, r *http.Request, e *scenario.Endpoint) {
	visible, _ := queryValue(r, e.Param)
	if visible == "" {
		visible = e.Value
	}
	var extra strings.Builder
	for _, h := range e.Hidden {
		f := strings.Fields(h)
		v, ok := queryValue(r, f[0])
		if !ok || v == "" {
			continue
		}
		switch f[1] {
		case "status":
			writeHTML(w, http.StatusForbidden, s.page("Forbidden", "<p>You don't have access to that.</p>"))
			return
		case "redirect":
			w.Header().Set("Location", "/login?next="+url.QueryEscape(r.URL.Path))
			w.WriteHeader(http.StatusFound)
			return
		case "header":
			w.Header().Set("X-"+strings.ToUpper(f[0][:1])+f[0][1:], "enabled")
		case "reflect":
			extra.WriteString("<p>" + html.EscapeString(f[0]) + ": " + html.EscapeString(v) + "</p>")
		case "content":
			extra.WriteString("<section class=\"" + html.EscapeString(f[0]) + "\"><h3>Details</h3><pre>queries: 3\ncache: hit\nrender: 12ms\nbuild: 4f1c2e9</pre></section>")
		}
	}
	var body strings.Builder
	fmt.Fprintf(&body, "<p>Showing %s %s.</p><table><tr><td>Status</td><td>Shipped</td></tr><tr><td>Items</td><td>3</td></tr></table>",
		html.EscapeString(e.Param), html.EscapeString(visible))
	body.WriteString(extra.String())
	if e.Echo {
		body.WriteString(`<link rel="canonical" href="` + html.EscapeString(r.URL.RequestURI()) + `">`)
		body.WriteString(`<p class="crumbs">You are here: ` + html.EscapeString(r.URL.RawQuery) + `</p>`)
	}
	if e.Noise {
		fmt.Fprintf(&body, `<input type="hidden" name="csrf" value="%016x"><p class="ad">%s</p>`, rand.Uint64(), ads[rand.Intn(len(ads))])
	}
	writeHTML(w, http.StatusOK, s.page("Details", body.String()))
}

var ads = []string{"Free shipping this week.", "New: the Ridge Flask in copper.", "Members save 10% on tents.", "Gift cards never expire."}
