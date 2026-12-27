package webd

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

// serveContent answers a hidden path the host has, the way nginx would:
// a directory asked for without its slash redirects to it. It reports
// whether it answered.
func (s *Server) serveContent(w http.ResponseWriter, r *http.Request) bool {
	want := scenario.ContentKey(r.URL.Path)
	for _, e := range s.cfg.Paths {
		p, status, err := scenario.ParseContentPath(e)
		if err != nil || scenario.ContentKey(p) != want {
			continue
		}
		if strings.HasSuffix(p, "/") && !strings.HasSuffix(r.URL.Path, "/") {
			http.Redirect(w, r, p, http.StatusMovedPermanently)
			return true
		}
		name := strings.Trim(p, "/")
		switch status {
		case http.StatusUnauthorized:
			w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
			writeHTML(w, status, "<html><head><title>401 Authorization Required</title></head><body><center><h1>401 Authorization Required</h1></center><hr><center>nginx</center></body></html>\n")
		case http.StatusForbidden:
			writeHTML(w, status, "<html><head><title>403 Forbidden</title></head><body><center><h1>403 Forbidden</h1></center><hr><center>nginx</center></body></html>\n")
		case http.StatusOK:
			writeHTML(w, status, contentPage(s.site, name))
		default:
			writeHTML(w, status, fmt.Sprintf("<html><head><title>%d</title></head><body><h1>%d</h1></body></html>\n", status, status))
		}
		return true
	}
	return false
}

// contentPage is a plausible page for a hidden path: its own title and
// enough text to differ from the site's other pages.
func contentPage(site, name string) string {
	title := strings.ReplaceAll(name, "/", " / ")
	var b strings.Builder
	fmt.Fprintf(&b, "<!DOCTYPE html>\n<html><head><title>%s · %s</title></head><body>\n<h1>%s</h1>\n", html.EscapeString(title), html.EscapeString(site), html.EscapeString(title))
	for i, line := range []string{"Status", "Last deploy", "Owner", "Notes"} {
		fmt.Fprintf(&b, "<p><b>%s</b>: %s</p>\n", line, html.EscapeString(fmt.Sprintf("%s-%d", name, (len(name)*7+i*13)%97)))
	}
	b.WriteString("</body></html>\n")
	return b.String()
}

// soft404 says "not found" with status 200, naming the path and a fresh
// request id, so its size changes with every path.
func soft404(w http.ResponseWriter, r *http.Request) {
	id := make([]byte, 6)
	rand.Read(id)
	writeHTML(w, http.StatusOK, fmt.Sprintf("<!DOCTYPE html><html><head><title>Page not found</title></head><body><h1>Page not found</h1>"+
		"<p>Sorry, we couldn't find <code>%s</code>.</p><p>Request id %s</p></body></html>\n", html.EscapeString(r.URL.Path), hex.EncodeToString(id)))
}

// limited reports whether this request goes over the host's rate limit,
// counting requests in one-second windows.
func (s *Server) limited() bool {
	if s.cfg.RateLimit <= 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Truncate(time.Second)
	if !now.Equal(s.window) {
		s.window, s.inWindow = now, 0
	}
	s.inWindow++
	return s.inWindow > s.cfg.RateLimit
}
