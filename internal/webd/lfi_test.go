package webd

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

func fetchPage(t *testing.T, s *Server, e scenario.Endpoint, query string) (int, string, string) {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", e.Path+"?"+query, nil)
	switch s.cfg.Role {
	case "lfi":
		s.serveLFI(w, r, &e)
	case "redir":
		s.serveRedir(w, r, &e)
	default:
		s.serveParams(w, r, &e)
	}
	body, _ := io.ReadAll(w.Result().Body)
	return w.Code, w.Header().Get("Location"), string(body)
}

func TestLFIPages(t *testing.T) {
	s := &Server{cfg: scenario.WebHost{Role: "lfi"}, seed: 7, site: "Shop"}
	docs := "/srv/app/docs/"
	for _, c := range []struct {
		e     scenario.Endpoint
		query string
		want  string
	}{
		{scenario.Endpoint{Path: "/d", Param: "f", Base: docs}, "f=../../../etc/passwd", "root:x:0:0"},
		{scenario.Endpoint{Path: "/d", Param: "f", Base: docs, Filter: "strip"}, "f=....//....//....//etc/passwd", "root:x:0:0"},
		{scenario.Endpoint{Path: "/d", Param: "f", Base: docs, Filter: "strip"}, "f=../../../etc/passwd", "</main>"},
		{scenario.Endpoint{Path: "/d", Param: "f", Base: docs, Filter: "basename"}, "f=../../../etc/passwd", "</main>"},
		{scenario.Endpoint{Path: "/d", Param: "f", Base: docs, Filter: "reject", Decode: true}, "f=%252e%252e%252f%252e%252e%252f%252e%252e%252fetc/passwd", "root:x:0:0"},
		{scenario.Endpoint{Path: "/i", Param: "p", Engine: "php"}, "p=/etc/passwd", "root:x:0:0"},
		{scenario.Endpoint{Path: "/i", Param: "p", Engine: "php", Suffix: ".php"}, "p=php://filter/read=string.rot13/resource=config", "$qo_cnff"},
		{scenario.Endpoint{Path: "/i", Param: "p", Engine: "php", Errors: "verbose"}, "p=data://text/plain,x", "data:// wrapper is disabled"},
		{scenario.Endpoint{Path: "/i", Param: "p", Engine: "php", Errors: "verbose"}, "p=nope", "Failed to open stream"},
		{scenario.Endpoint{Path: "/i", Param: "p", Engine: "php"}, "p=pages/about.php", "About us"},
	} {
		_, _, body := fetchPage(t, s, c.e, c.query)
		if !strings.Contains(body, c.want) {
			t.Errorf("%+v %s: no %q in %s", c.e, c.query, c.want, body)
		}
		if c.want == "</main>" && strings.Contains(body, "root:x") {
			t.Errorf("%+v %s: read /etc/passwd", c.e, c.query)
		}
	}
	_, _, body := fetchPage(t, s, scenario.Endpoint{Path: "/i", Param: "p", Engine: "php"}, "p=config.php")
	if strings.Contains(body, "TS{") {
		t.Error("including config.php runs it; only php://filter shows its source")
	}
}

func TestRedirChecks(t *testing.T) {
	s := &Server{cfg: scenario.WebHost{Role: "redir"}, domain: "shop.test"}
	for _, c := range []struct {
		filter, to, want string
	}{
		{"", "https://evil.test/", "https://evil.test/"},
		{"slash", "//evil.test/", "//evil.test/"},
		{"slash", "https://evil.test/", "/"},
		{"contains", "https://evil.test/?shop.test", "https://evil.test/?shop.test"},
		{"suffix", "https://evilshop.test/", "https://evilshop.test/"},
		{"relative", "/account", "/account"},
		{"relative", "//evil.test/", "/"},
		{"relative", "/%5Cevil.test", "/"},
		{"relative", "/%09/evil.test", "/"},
		{"allowlist", "https://shop.test/cart", "https://shop.test/cart"},
		{"allowlist", "https://shop.test@evil.test/", "/"},
		{"allowlist", "https://evilshop.test/", "/"},
		{"fixed", "https://shop.test/", "/account"},
	} {
		_, loc, _ := fetchPage(t, s, scenario.Endpoint{Path: "/r", Param: "u", Filter: c.filter}, "u="+c.to)
		if loc != c.want {
			t.Errorf("%s %s: Location %q, want %q", c.filter, c.to, loc, c.want)
		}
	}
}

func TestHiddenParams(t *testing.T) {
	s := &Server{cfg: scenario.WebHost{Role: "params"}}
	e := scenario.Endpoint{Path: "/o", Param: "id", Value: "1", Hidden: []string{"debug content", "admin status"}}
	_, _, plain := fetchPage(t, s, e, "id=1&other=1")
	_, _, debug := fetchPage(t, s, e, "id=1&debug=1")
	code, _, _ := fetchPage(t, s, e, "id=1&admin=1")
	if plain == debug || code != 403 || !strings.Contains(debug, "queries: 3") {
		t.Fatalf("hidden parameters should change the page: code %d", code)
	}
	if _, _, again := fetchPage(t, s, e, "id=1&zzz=1"); again != plain {
		t.Fatal("an unknown parameter changed the page")
	}
}
