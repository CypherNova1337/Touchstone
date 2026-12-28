package webd

import (
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

var scriptTag = regexp.MustCompile(`(?i)</?script`)

// xssEscape applies a page's escaping the way the matching hand-rolled
// code would. strip-script removes script tags once, which nested or
// non-script payloads walk straight past.
func xssEscape(v, how string) string {
	switch how {
	case "html":
		return html.EscapeString(v)
	case "angle":
		return strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(v)
	case "slashes":
		return strings.NewReplacer(`\`, `\\`, `'`, `\'`, `"`, `\"`).Replace(v)
	case "strip-script":
		return scriptTag.ReplaceAllString(v, "")
	}
	return v
}

func (s *Server) serveXSS(w http.ResponseWriter, r *http.Request, e *scenario.Endpoint) {
	raw, given := queryValue(r, e.Param)
	if !given || raw == "" {
		writeHTML(w, http.StatusOK, s.page("Search", fmt.Sprintf(`<form><input name="%s"><button>Go</button></form>`, html.EscapeString(e.Param))))
		return
	}
	v := xssEscape(raw, e.Escape)
	switch e.Type {
	case "text":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fmt.Fprintf(w, "Results for: %s\n", v)
		return
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fmt.Fprintf(w, "{\"query\":\"%s\",\"results\":[]}\n", v)
		return
	}
	var body string
	switch e.Context {
	case "html":
		body = "<p>Results for: " + v + "</p><p>No products matched.</p>"
	case "attr":
		body = `<form><input name="` + e.Param + `" value="` + v + `"><button>Search</button></form><p>No products matched.</p>`
	case "attr-single":
		body = `<form><input name='` + e.Param + `' value='` + v + `'><button>Search</button></form><p>No products matched.</p>`
	case "attr-unquoted":
		body = `<form><input name=` + e.Param + ` value=` + v + `><button>Search</button></form><p>No products matched.</p>`
	case "script":
		body = "<p>No products matched.</p><script>var q = '" + v + "'; document.title = 'Search: ' + q;</script>"
	case "href":
		body = `<p>You're being sent on.</p><p><a href="` + v + `">Continue</a></p>`
	case "textarea":
		body = "<form><textarea name=\"" + e.Param + "\">" + v + "</textarea><button>Send</button></form>"
	case "comment":
		body = "<!-- last search: " + v + " --><p>No products matched.</p>"
	}
	writeHTML(w, http.StatusOK, s.page("Results", body))
}
