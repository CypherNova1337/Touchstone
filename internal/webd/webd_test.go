package webd

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

func serve(t *testing.T, site scenario.Site, h scenario.WebHost) *Server {
	t.Helper()
	s := &scenario.Scenario{Input: scenario.Input{Domain: "www.target.test"}, World: scenario.World{Site: site}}
	srv := New(s, h)
	if err := srv.Start("127.0.0.1:0", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	return srv
}

// get fetches path from addr with the given Host header, without following redirects.
func get(t *testing.T, addr, scheme, host, path string) (*http.Response, string, *tls.ConnectionState) {
	t.Helper()
	c := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, n, addr)
			},
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: host},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := c.Get(scheme + "://" + host + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b), resp.TLS
}

func TestOriginOptions(t *testing.T) {
	srv := serve(t, scenario.Site{Name: "Acme"}, scenario.WebHost{
		Name: "o", Role: "origin", VhostOnly: true, RootRedirect: "/en/", HTTPSOnly: true,
	})
	h, hs := srv.Addrs()

	if r, _, _ := get(t, h, "http", "www.target.test", "/en/"); r.StatusCode != 301 {
		t.Fatalf("https_only: got %d", r.StatusCode)
	}
	if r, _, _ := get(t, hs, "https", "www.target.test", "/"); r.StatusCode != 302 || r.Header.Get("Location") != "/en/" {
		t.Fatalf("root_redirect: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if _, body, st := get(t, hs, "https", "www.target.test", "/en/"); !strings.Contains(body, "<title>Acme |") ||
		st.PeerCertificates[0].DNSNames[0] != "www.target.test" {
		t.Fatalf("site over https with the domain's certificate expected")
	}
	if _, body, _ := get(t, hs, "https", "10.0.0.1", "/en/"); !strings.Contains(body, "Welcome to nginx") {
		t.Fatal("vhost_only: without the right Host it should look like any default server")
	}
	if st := srv.Stats(); st.Requests != 4 || st.HTTPS != 3 || st.WithDomain != 3 {
		t.Fatalf("stats %+v", st)
	}
}

func TestDecoys(t *testing.T) {
	look := serve(t, scenario.Site{Name: "Acme"}, scenario.WebHost{Name: "l", Role: "lookalike", Site: "Zenith"})
	red := serve(t, scenario.Site{Name: "Acme"}, scenario.WebHost{Name: "r", Role: "redirect", RedirectTo: "https://www.target.test/"})
	cert := serve(t, scenario.Site{Name: "Acme"}, scenario.WebHost{Name: "c", Role: "default", Cert: []string{"*.target.test"}})

	lh, _ := look.Addrs()
	if _, body, _ := get(t, lh, "http", "www.target.test", "/"); !strings.Contains(body, "Zenith") || strings.Contains(body, "Acme") {
		t.Fatal("lookalike should serve its own shop on the same template")
	}
	rh, _ := red.Addrs()
	if r, _, _ := get(t, rh, "http", "x", "/anything"); r.StatusCode != 301 || r.Header.Get("Location") != "https://www.target.test/" {
		t.Fatalf("redirect: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	_, ch := cert.Addrs()
	if _, _, st := get(t, ch, "https", "www.target.test", "/"); st.PeerCertificates[0].DNSNames[0] != "*.target.test" {
		t.Fatal("cert override ignored")
	}
}

func TestTemplatesShareMarkupNotWords(t *testing.T) {
	a, b := ShopPage("Acme", "/", ""), ShopPage("Zenith", "/", "")
	if a == b || ShopPage("Acme", "/", "") != a {
		t.Fatal("pages must be deterministic per site and differ between sites")
	}
	if strings.Count(a, "<li class=\"product\">") != 9 || strings.Count(b, "<li class=\"product\">") != 9 {
		t.Fatal("both shops should use the same template")
	}
}

func TestDynamicPagesChange(t *testing.T) {
	srv := serve(t, scenario.Site{Name: "Acme", Dynamic: true}, scenario.WebHost{Name: "f", Role: "front"})
	h, _ := srv.Addrs()
	_, one, _ := get(t, h, "http", "www.target.test", "/")
	_, two, _ := get(t, h, "http", "www.target.test", "/")
	if one == two || !strings.Contains(one, "csrf-token") {
		t.Fatal("dynamic pages should differ between requests")
	}
}

func TestClosedAndDeadDoNotListen(t *testing.T) {
	for _, role := range []string{"closed", "dead"} {
		srv := serve(t, scenario.Site{Name: "Acme"}, scenario.WebHost{Name: role, Role: role})
		if h, hs := srv.Addrs(); h != "" || hs != "" {
			t.Fatalf("%s should not listen", role)
		}
	}
}

func TestHostIn(t *testing.T) {
	cases := map[string]string{
		"http://abc.oast.test/x":  "abc.oast.test",
		"//abc.oast.test/":        "abc.oast.test",
		"abc.oast.test:8080":      "abc.oast.test",
		"ABC.oast.test.":          "abc.oast.test",
		"abc.oast.test, 10.0.0.1": "abc.oast.test",
		"10.0.0.1":                "",
		"localhost":               "",
		"$(id).oast.test":         "",
		"http://[::1]/":           "",
	}
	for in, want := range cases {
		if got := hostIn(in); got != want {
			t.Errorf("hostIn(%q) = %q, want %q", in, got, want)
		}
	}
}
