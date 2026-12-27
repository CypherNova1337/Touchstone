package webd

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

func TestAllowOrigin(t *testing.T) {
	const host = "api.shop.test"
	cases := []struct {
		policy, origin string
		allowed, creds bool
	}{
		{"reflect", "https://evil.example", true, true},
		{"reflect", "", false, false},
		{"null", "null", true, true},
		{"null", "https://evil.example", false, false},
		{"prefix", "https://api.shop.test.evil.example", true, true},
		{"prefix", "https://evil.example", false, false},
		{"suffix", "https://evilshop.test", true, true},
		{"suffix", "https://evil.example", false, false},
		{"suffix", "https://shop.test.evil.example", false, false},
		{"unescaped-dot", "https://apixshop.test", true, true},
		{"unescaped-dot", "https://api.shop.test.evil.example", false, false},
		{"subdomain", "https://x.api.shop.test", true, true},
		{"subdomain", "https://evilapi.shop.test", false, false},
		{"strict", "https://api.shop.test", true, true},
		{"strict", "http://api.shop.test", false, false},
		{"strict", "https://api.shop.test.evil.example", false, false},
		{"strict", "null", false, false},
	}
	for _, c := range cases {
		acao, creds := allowOrigin(c.policy, c.origin, host, "shop.test")
		if (acao != "") != c.allowed || creds != c.creds {
			t.Errorf("%s with %q: got %q creds=%v", c.policy, c.origin, acao, creds)
		}
		if c.allowed && acao != c.origin {
			t.Errorf("%s with %q: echoed %q", c.policy, c.origin, acao)
		}
	}
	if acao, creds := allowOrigin("wildcard", "https://evil.example", host, "shop.test"); acao != "*" || creds {
		t.Errorf("wildcard: %q %v", acao, creds)
	}
}

func TestCORSHandler(t *testing.T) {
	srv := serve(t, scenario.Site{Name: "Shop"}, scenario.WebHost{Name: "api", Role: "cors", CORS: "reflect"})
	h, _ := srv.Addrs()
	req, _ := http.NewRequest(http.MethodOptions, "http://"+h+"/", nil)
	req.Host = "api.shop.test"
	req.Header.Set("Origin", "https://evil.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != "https://evil.example" ||
		resp.Header.Get("Access-Control-Allow-Credentials") != "true" || resp.Header.Get("Vary") != "Origin" {
		t.Fatalf("preflight: %d %v", resp.StatusCode, resp.Header)
	}
}

// raw sends a request line by hand, so the target sees exactly the bytes
// a scanner sends, and returns the response head as text.
func raw(t *testing.T, addr, target string, header ...string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: login.shop.test\r\n%sConnection: close\r\n\r\n", target, strings.Join(header, ""))
	b, _ := io.ReadAll(bufio.NewReader(c))
	head, _, _ := strings.Cut(string(b), "\r\n\r\n")
	return head
}

func headerLines(head string) map[string]string {
	out := map[string]string{}
	// Clients end header lines at a bare LF too, so split on that.
	for _, l := range strings.Split(head, "\n")[1:] {
		if k, v, ok := strings.Cut(strings.TrimSuffix(l, "\r"), ":"); ok {
			out[strings.ToLower(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func TestCRLF(t *testing.T) {
	param := []string{"param:next"}
	cases := []struct {
		name     string
		host     scenario.WebHost
		target   string
		injected bool
	}{
		{"param", scenario.WebHost{Role: "crlf", Inject: param}, "/login?next=/x%0d%0aX-Probe:%20injected", true},
		{"param bare LF", scenario.WebHost{Role: "crlf", Inject: param}, "/login?next=/x%0aX-Probe:%20injected", true},
		{"param clean", scenario.WebHost{Role: "crlf", Inject: param}, "/login?next=/account", false},
		{"safe", scenario.WebHost{Role: "crlf-safe", Inject: param}, "/login?next=/x%0d%0aX-Probe:%20injected", false},
		{"path", scenario.WebHost{Role: "crlf", Inject: []string{"path"}}, "/%0d%0aX-Probe:%20injected", true},
		{"unicode", scenario.WebHost{Role: "crlf", CRLF: "unicode", Inject: param}, "/go?next=/x%E5%98%8D%E5%98%8AX-Probe:%20injected", true},
		{"unicode blocks ascii", scenario.WebHost{Role: "crlf", CRLF: "unicode", Inject: param}, "/go?next=/x%0d%0aX-Probe:%20injected", false},
		{"raw mode ignores the trick", scenario.WebHost{Role: "crlf", Inject: param}, "/go?next=/x%E5%98%8D%E5%98%8AX-Probe:%20injected", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.host.Name = "login"
			srv := serve(t, scenario.Site{Name: "Shop"}, c.host)
			h, _ := srv.Addrs()
			got := headerLines(raw(t, h, c.target))
			if (got["x-probe"] == "injected") != c.injected {
				t.Fatalf("injected=%v, headers %v", !c.injected, got)
			}
		})
	}
}

func TestCRLFEchoIsBounded(t *testing.T) {
	srv := serve(t, scenario.Site{Name: "Shop"}, scenario.WebHost{Name: "login", Role: "crlf", Inject: []string{"param:next"}})
	h, _ := srv.Addrs()
	head := raw(t, h, "/login?next=/"+strings.Repeat("a", 20000))
	if loc := headerLines(head)["location"]; len(loc) != maxEcho {
		t.Fatalf("Location is %d bytes", len(loc))
	}
}

func TestHopByHop(t *testing.T) {
	srv := serve(t, scenario.Site{Name: "Shop"}, scenario.WebHost{Name: "admin", Role: "hbh", HBHHeader: "X-Real-IP"})
	h, _ := srv.Addrs()
	for conn, want := range map[string]int{
		"":                            http.StatusForbidden,
		"keep-alive":                  http.StatusForbidden,
		"keep-alive, X-Forwarded-For": http.StatusForbidden,
		"keep-alive, x-real-ip":       http.StatusOK,
		"X-Real-IP":                   http.StatusOK,
	} {
		head := raw(t, h, "/", func() string {
			if conn == "" {
				return ""
			}
			return "Connection: " + conn + "\r\n"
		}())
		if !strings.Contains(strings.SplitN(head, "\r\n", 2)[0], fmt.Sprint(want)) {
			t.Errorf("Connection %q: %s", conn, strings.SplitN(head, "\r\n", 2)[0])
		}
	}
}

func TestJitterChangesSize(t *testing.T) {
	srv := serve(t, scenario.Site{Name: "Shop"}, scenario.WebHost{Name: "news", Role: "default", Jitter: true})
	h, _ := srv.Addrs()
	sizes := map[int]bool{}
	for i := 0; i < 6; i++ {
		_, body, _ := get(t, h, "http", "news.shop.test", "/")
		sizes[len(body)] = true
	}
	if len(sizes) < 3 {
		t.Fatalf("page size barely changes: %v", sizes)
	}
}

func TestExposuresAndCatchAll(t *testing.T) {
	srv := serve(t, scenario.Site{Name: "Shop"}, scenario.WebHost{Name: "app", Role: "app", CatchAll: "spa", Expose: []string{"env", "git"}})
	h, _ := srv.Addrs()
	for path, want := range map[string]string{
		"/.env":          "DB_PASSWORD=",
		"//.env":         "DB_PASSWORD=",
		"/.git/config":   "[core]",
		"/.git/HEAD":     "ref: refs/heads/main",
		"/phpinfo.php":   `id="root"`,
		"/anything/else": `id="root"`,
	} {
		resp, body, _ := get(t, h, "http", "app.shop.test", path)
		if resp.StatusCode != 200 || !strings.Contains(body, want) {
			t.Errorf("%s: %d %q", path, resp.StatusCode, body[:min(len(body), 60)])
		}
	}
	deny := serve(t, scenario.Site{Name: "Shop"}, scenario.WebHost{Name: "d", Role: "app", CatchAll: "deny"})
	d, _ := deny.Addrs()
	if resp, _, _ := get(t, d, "http", "d.shop.test", "/.env"); resp.StatusCode != 403 {
		t.Errorf("deny: dotfile got %d", resp.StatusCode)
	}
	if resp, _, _ := get(t, d, "http", "d.shop.test", "/nope"); resp.StatusCode != 404 {
		t.Errorf("deny: other path got %d", resp.StatusCode)
	}
}

func TestServiceAndQuote(t *testing.T) {
	svc := serve(t, scenario.Site{Name: "Shop"}, scenario.WebHost{Name: "gh", Role: "service", Service: "github", Claimed: []string{"blog.shop.test"}})
	h, _ := svc.Addrs()
	if resp, body, _ := get(t, h, "http", "docs.shop.test", "/"); resp.StatusCode != 404 || !strings.Contains(body, "There isn't a GitHub Pages site here.") {
		t.Errorf("unclaimed: %d", resp.StatusCode)
	}
	if resp, body, _ := get(t, h, "http", "blog.shop.test", "/"); resp.StatusCode != 200 || strings.Contains(body, "GitHub Pages") {
		t.Errorf("claimed: %d", resp.StatusCode)
	}
	q := serve(t, scenario.Site{Name: "Shop"}, scenario.WebHost{Name: "help", Role: "quote", Service: "s3"})
	qa, _ := q.Addrs()
	if resp, body, _ := get(t, qa, "http", "help.shop.test", "/"); resp.StatusCode != 200 || !strings.Contains(body, "NoSuchBucket") {
		t.Errorf("quote: %d", resp.StatusCode)
	}
}

func TestEveryExposureHasContent(t *testing.T) {
	for path, kind := range scenario.ExposurePaths {
		e, ok := Exposures[kind]
		if !ok || e.ContentType == "" || e.Body("x.test") == "" {
			t.Errorf("%s: kind %q has no content", path, kind)
		}
	}
	for name := range scenario.Services {
		if Services[name].Page == "" {
			t.Errorf("service %s has no page", name)
		}
	}
}

func TestContentAndRateLimit(t *testing.T) {
	srv := serve(t, scenario.Site{Name: "Shop"}, scenario.WebHost{Name: "w", Role: "app", CatchAll: "soft-404", Paths: []string{"/admin/ 401", "/api/", "/robots.txt"}})
	h, _ := srv.Addrs()
	for path, want := range map[string]int{"/admin": 301, "/admin/": 401, "/api/": 200, "/robots.txt": 200, "/nope": 200} {
		if resp, _, _ := get(t, h, "http", "w.shop.test", path); resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, resp.StatusCode, want)
		}
	}
	_, a, _ := get(t, h, "http", "w.shop.test", "/one")
	_, b, _ := get(t, h, "http", "w.shop.test", "/a-much-longer-path")
	if len(a) == len(b) || !strings.Contains(a, "Page not found") {
		t.Error("soft 404 should name the path, so its size changes")
	}
	lim := serve(t, scenario.Site{Name: "Shop"}, scenario.WebHost{Name: "l", Role: "app", RateLimit: 3, Paths: []string{"/x"}})
	lh, _ := lim.Addrs()
	codes := map[int]int{}
	for i := 0; i < 8; i++ {
		resp, _, _ := get(t, lh, "http", "l.shop.test", "/x")
		codes[resp.StatusCode]++
	}
	if codes[429] == 0 || codes[200] == 0 {
		t.Errorf("rate limit: %v", codes)
	}
}
