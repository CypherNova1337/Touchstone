package webd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

// FuzzHandle sends arbitrary requests to a host of every role that doesn't
// call out: whatever a tool sends, the range must answer without failing.
func FuzzHandle(f *testing.F) {
	f.Add("/", "shop.test", "https://evil.example", "keep-alive, X-Forwarded-For")
	f.Add("/login?next=/x%0d%0aSet-Cookie:a=b", "login.shop.test", "null", "close")
	f.Add("//.git/config", "dev.shop.test", "", "")
	f.Add("/go?next=%E5%98%8D%E5%98%8A", "intl.shop.test", "https://shop.test.evil", "X-Real-IP")
	s := &scenario.Scenario{Input: scenario.Input{Domain: "shop.test"}, World: scenario.World{Site: scenario.Site{Name: "Shop", Dynamic: true}}}
	var servers []*Server
	for _, h := range []scenario.WebHost{
		{Name: "o", Role: "origin", VhostOnly: true, RootRedirect: "/en/"},
		{Name: "l", Role: "lookalike", Site: "Other"},
		{Name: "r", Role: "redirect", RedirectTo: "https://shop.test/"},
		{Name: "c1", Role: "cors", CORS: "unescaped-dot"},
		{Name: "c2", Role: "cors", CORS: "prefix"},
		{Name: "x1", Role: "crlf", CRLF: "unicode", Inject: []string{"param:next", "path", "header:Referer"}},
		{Name: "x2", Role: "crlf-safe", Inject: []string{"param:next"}},
		{Name: "h", Role: "hbh", HBHHeader: "X-Real-IP"},
		{Name: "re", Role: "reflect", Inject: []string{"param:q", "header:X-Forwarded-For"}},
		{Name: "or", Role: "open-redirect", Inject: []string{"param:next"}},
		{Name: "a", Role: "app", CatchAll: "spa", Expose: []string{"git", "env", "ds-store"}},
		{Name: "j", Role: "app", CatchAll: "json-404"},
		{Name: "d", Role: "app", CatchAll: "deny", Expose: []string{"listing"}},
		{Name: "sv", Role: "service", Service: "s3", Claimed: []string{"media.shop.test"}},
		{Name: "q", Role: "quote", Service: "github"},
		{Name: "df", Role: "default", Jitter: true},
	} {
		servers = append(servers, New(s, h))
	}
	f.Fuzz(func(t *testing.T, path, host, origin, conn string) {
		req, err := http.NewRequest(http.MethodGet, "http://x/", strings.NewReader(""))
		if err != nil {
			return
		}
		if u, err := req.URL.Parse(path); err == nil {
			req.URL = u
		}
		req.Host = host
		req.Header.Set("Origin", origin)
		req.Header.Set("Connection", conn)
		req.Header.Set("Referer", origin)
		req.RemoteAddr = "10.77.0.50:4000"
		for _, srv := range servers {
			srv.traced(httptest.NewRecorder(), req.Clone(req.Context()))
		}
	})
}
