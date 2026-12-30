package scenario

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `id: t/sample
track: dns
seed: 7
world:
  zones:
    - name: target.test
      records:
        - {name: "{r0}", type: A, value: 192.0.2.1}
  resolvers:
    - {name: honest, ip: 10.77.0.2}
    - {name: bad, ip: 10.77.0.9, hijack_ip: 198.51.100.1}
input:
  wordlist: lists/w.txt
selftest:
  - {query: "{r0}.target.test", via: honest, expect: 192.0.2.1}
`

func write(t *testing.T) string {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "lists"), 0o755)
	os.WriteFile(filepath.Join(dir, "lists", "w.txt"), []byte("www\n{r0}\n"), 0o644)
	p := filepath.Join(dir, "s.yaml")
	os.WriteFile(p, []byte(sample), 0o644)
	return p
}

func TestSeedLabelsAndOffset(t *testing.T) {
	p := write(t)
	a, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := LoadWith(p, Options{SeedOffset: 1000})
	la, lb := a.World.Zones[0].Records[0].Name, b.World.Zones[0].Records[0].Name
	if strings.Contains(la, "{") || la == lb {
		t.Fatalf("labels not substituted or not reseeded: %q %q", la, lb)
	}
	if a.Wordlist[1] != la || b.Wordlist[1] != lb {
		t.Fatalf("wordlist must use the same labels: %v %v", a.Wordlist, b.Wordlist)
	}
	if b.Seed != a.Seed+1000 {
		t.Fatalf("seed %d", b.Seed)
	}
	again, _ := Load(p)
	if again.World.Zones[0].Records[0].Name != la {
		t.Fatal("same seed must give the same labels")
	}
}

func TestRemapKeepsHostNumbers(t *testing.T) {
	s, err := LoadWith(write(t), Options{Subnet: "10.201.7.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Selftest[0].Expect != "192.0.2.1" {
		t.Fatalf("an address outside the subnet must stay: %s", s.Selftest[0].Expect)
	}
	if s.World.Resolvers[0].IP != "10.201.7.2" || s.World.Resolvers[1].IP != "10.201.7.9" || s.Subnet != "10.201.7.0/24" {
		t.Fatalf("got %+v %s", s.World.Resolvers, s.Subnet)
	}
	if _, err := LoadWith(write(t), Options{Subnet: "10.201.0.0/16"}); err == nil {
		t.Fatal("different-size subnet should be refused")
	}
}

func TestTrustedFallsBackToHonest(t *testing.T) {
	s, _ := Load(write(t))
	tr := s.TrustedResolvers()
	if len(tr) != 1 || tr[0].Name != "honest" {
		t.Fatalf("%+v", tr)
	}
}

func TestValidationRejectsHostileScenarios(t *testing.T) {
	cases := map[string][2]string{
		"shell in domain":       {"input:\n  wordlist: lists/w.txt\n", "input:\n  domain: \"x.test;touch /tmp/pwned\"\n  wordlist: lists/w.txt\n"},
		"traversal in id":       {"id: t/sample", "id: \"..\""},
		"traversal in resolver": {"{name: honest, ip: 10.77.0.2}", "{name: \"../../etc\", ip: 10.77.0.2}"},
		"wordlist outside repo": {"wordlist: lists/w.txt", "wordlist: ../../../../etc/passwd"},
		"absolute wordlist":     {"wordlist: lists/w.txt", "wordlist: /etc/passwd"},
		"gateway address":       {"ip: 10.77.0.2}", "ip: 10.77.0.1}"},
		"duplicate address":     {"ip: 10.77.0.9,", "ip: 10.77.0.2,"},
		"bad record name":       {`{name: "{r0}", type: A`, `{name: "a b", type: A`},
		"A record not an IP":    {"value: 192.0.2.1}", "value: \"$(id)\"}"},
		"newline in seed":       {"input:\n", "input:\n  seeds: [\"a.target.test\\nevil.example\"]\n"},
	}
	for name, c := range cases {
		dir := t.TempDir()
		os.MkdirAll(filepath.Join(dir, "lists"), 0o755)
		os.WriteFile(filepath.Join(dir, "lists", "w.txt"), []byte("www\n"), 0o644)
		body := strings.Replace(sample, c[0], c[1], 1)
		if body == sample {
			t.Fatalf("%s: test pattern %q not found", name, c[0])
		}
		p := filepath.Join(dir, "s.yaml")
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: scenario was accepted", name)
		}
	}
}

func TestOASTFieldsAreChecked(t *testing.T) {
	base := `id: t/oast
track: oast
world:
  zones:
    - name: shop.test
      records:
        - {name: www, type: A, value: 192.0.2.1}
    - name: oast.test
      forward: "@collector"
  resolvers:
    - {name: honest, ip: 10.77.0.2}
  hosts:
    - {name: collector, ip: 10.77.0.9, role: collector, domain: oast.test}
    - {name: app, ip: 10.77.0.20, role: ssrf, path: "/f?url=x", inject: ["param:url"]}
selftest:
  - {url: "http://shop.test/", via: app, status: 200}
`
	dir := t.TempDir()
	p := filepath.Join(dir, "s.yaml")
	os.WriteFile(p, []byte(base), 0o644)
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if hs := s.OriginHosts(); len(hs) != 1 || hs[0].Name != "app" || hs[0].Callback != "http" {
		t.Fatalf("oast truth: %+v", hs)
	}
	if cs := s.CandidateHosts(); len(cs) != 1 {
		t.Fatalf("the collector must not be a target: %+v", cs)
	}
	for name, swap := range map[string][2]string{
		"bad inject":        {`inject: ["param:url"]`, `inject: ["cookie:sid"]`},
		"no inject":         {`, inject: ["param:url"]`, ``},
		"path with quote":   {`path: "/f?url=x"`, `path: "/f?url=x'"`},
		"forward to a host": {`forward: "@collector"`, `forward: "@app"`},
		"collector domain":  {`domain: oast.test`, `domain: "oast test"`},
		"long delay":        {`inject: ["param:url"]}`, `inject: ["param:url"], callback_delay: 1h}`},
		"bad callback":      {`inject: ["param:url"]}`, `inject: ["param:url"], callback: tcp}`},
	} {
		body := strings.Replace(base, swap[0], swap[1], 1)
		if body == base {
			t.Fatalf("%s: pattern not found", name)
		}
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func loadText(t *testing.T, body string) (*Scenario, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s.yaml")
	os.WriteFile(p, []byte(body), 0o644)
	return Load(p)
}

func TestWebFieldsAreChecked(t *testing.T) {
	base := `id: t/cors
track: cors
world:
  zones:
    - name: shop.test
      records:
        - {name: api, type: A, value: "@api"}
  resolvers:
    - {name: honest, ip: 10.77.0.2}
  hosts:
    - {name: api, ip: 10.77.0.20, role: cors, cors: reflect, hostname: api.shop.test}
    - {name: me, ip: 10.77.0.21, role: cors, cors: subdomain, hostname: me.shop.test}
    - {name: gate, ip: 10.77.0.22, role: crlf, crlf: unicode, inject: ["param:next"]}
    - {name: admin, ip: 10.77.0.23, role: hbh, hbh_header: X-Real-IP}
selftest:
  - {url: "http://api.shop.test/", via: api, headers: {Origin: "https://e.example"}, expect_header: "Access-Control-Allow-Origin:"}
`
	s, err := loadText(t, base)
	if err != nil {
		t.Fatal(err)
	}
	if hs := s.OriginHosts(); len(hs) != 1 || hs[0].Name != "api" {
		t.Fatalf("only the reflecting API is vulnerable in a cors world: %+v", hs)
	}
	if n := s.NeutralHosts(); len(n) != 1 || n[0].Name != "me" {
		t.Fatalf("subdomain trust should be neutral: %v", n)
	}
	for name, swap := range map[string][2]string{
		"unknown cors policy":  {"cors: reflect", "cors: everything"},
		"bad hostname":         {"hostname: api.shop.test", `hostname: "api.shop.test\nX: y"`},
		"unknown crlf mode":    {"crlf: unicode", "crlf: utf7"},
		"crlf without inject":  {`crlf: unicode, inject: ["param:next"]`, "crlf: unicode"},
		"header in hbh_header": {"hbh_header: X-Real-IP", `hbh_header: "X-Real-IP\r\nX: y"`},
	} {
		body := strings.Replace(base, swap[0], swap[1], 1)
		if body == base {
			t.Fatalf("%s: pattern not found", name)
		}
		if _, err := loadText(t, body); err == nil {
			t.Errorf("%s: scenario was accepted", name)
		}
	}
}

func TestFilesWorlds(t *testing.T) {
	base := `id: t/secrets
track: secrets
seed: 3
world:
  files:
    - {name: app.min.js, kind: bundle, size: 2000, secrets: [github-token], decoys: [aws-example]}
    - {name: .env, kind: env, secrets: [sendgrid]}
`
	s, err := loadText(t, base)
	if err != nil {
		t.Fatal(err)
	}
	if !s.FilesOnly() {
		t.Fatal("a world with only files needs no range")
	}
	for name, swap := range map[string][2]string{
		"traversal":      {"name: .env,", "name: ../../.env,"},
		"dot-dot":        {"name: .env,", "name: ..,"},
		"slash":          {"name: .env,", "name: a/b,"},
		"duplicate":      {"name: .env,", "name: app.min.js,"},
		"unknown secret": {"secrets: [sendgrid]", "secrets: [mystery]"},
		"unknown decoy":  {"decoys: [aws-example]", "decoys: [mystery]"},
		"unknown kind":   {"kind: env", "kind: binary"},
		"huge file":      {"size: 2000", "size: 999999999"},
	} {
		body := strings.Replace(base, swap[0], swap[1], 1)
		if body == base {
			t.Fatalf("%s: pattern not found", name)
		}
		if _, err := loadText(t, body); err == nil {
			t.Errorf("%s: scenario was accepted", name)
		}
	}
}

func TestCorpusWorlds(t *testing.T) {
	base := `id: t/patterns
track: patterns
world:
  corpus:
    category: redirect
    match: ["/x?next=1"]
`
	s, err := loadText(t, base)
	if err != nil {
		t.Fatal(err)
	}
	if !s.FilesOnly() {
		t.Fatal("a corpus world needs no range")
	}
	for name, swap := range map[string][2]string{
		"unknown category": {"category: redirect", "category: everything"},
		"multi-line case":  {`match: ["/x?next=1"]`, `match: ["/x?next=1\nother"]`},
		"empty case":       {`match: ["/x?next=1"]`, `match: [""]`},
		"files and corpus": {"  corpus:", "  files: [{name: a.js, secrets: [jwt]}]\n  corpus:"},
	} {
		body := strings.Replace(base, swap[0], swap[1], 1)
		if body == base {
			t.Fatalf("%s: pattern not found", name)
		}
		if _, err := loadText(t, body); err == nil {
			t.Errorf("%s: scenario was accepted", name)
		}
	}
}

func TestRemapMovesProbeAddresses(t *testing.T) {
	body := strings.Replace(sample, "expect: 192.0.2.1}", "expect: 192.0.2.1}\n  - {query: \"{r0}.target.test\", via: bad, expect: 10.77.0.9}", 1)
	s, err := loadTextWith(t, body, Options{Subnet: "10.201.7.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Selftest[1].Expect != "10.201.7.9" {
		t.Fatalf("probe address inside the subnet must move: %s", s.Selftest[1].Expect)
	}
}

func loadTextWith(t *testing.T, body string, o Options) (*Scenario, error) {
	t.Helper()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "lists"), 0o755)
	os.WriteFile(filepath.Join(dir, "lists", "w.txt"), []byte("www\n"), 0o644)
	p := filepath.Join(dir, "s.yaml")
	os.WriteFile(p, []byte(body), 0o644)
	return LoadWith(p, o)
}

func TestExposureAndTakeoverFieldsAreChecked(t *testing.T) {
	base := `id: t/takeover
track: takeover
world:
  zones:
    - name: shop.test
      records:
        - {name: docs, type: CNAME, value: "x.github.io."}
    - name: github.io
      records:
        - {name: x, type: A, value: "@gh"}
  resolvers:
    - {name: honest, ip: 10.77.0.2}
  hosts:
    - {name: gh, ip: 10.77.0.30, role: service, service: github, claimed: [blog.shop.test]}
    - {name: dev, ip: 10.77.0.21, role: app, hostname: dev.shop.test, expose: [git], catch_all: spa}
input:
  domain: shop.test
  targets: [docs.shop.test]
`
	if _, err := loadText(t, base); err != nil {
		t.Fatal(err)
	}
	for name, swap := range map[string][2]string{
		"unknown service":   {"service: github", "service: myspace"},
		"bad claimed name":  {"claimed: [blog.shop.test]", `claimed: ["blog shop"]`},
		"unknown exposure":  {"expose: [git]", "expose: [passwords]"},
		"unknown catch-all": {"catch_all: spa", "catch_all: teapot"},
		"bad target":        {"targets: [docs.shop.test]", `targets: ["docs.shop.test;id"]`},
	} {
		body := strings.Replace(base, swap[0], swap[1], 1)
		if body == base {
			t.Fatalf("%s: pattern not found", name)
		}
		if _, err := loadText(t, body); err == nil {
			t.Errorf("%s: scenario was accepted", name)
		}
	}
}

func TestReseedShufflesHostAddresses(t *testing.T) {
	body := `id: t/web
track: cors
world:
  zones:
    - name: shop.test
      records:
        - {name: a, type: A, value: "@a"}
  resolvers:
    - {name: honest, ip: 10.77.0.2}
  hosts:
    - {name: a, ip: 10.77.0.20, role: cors, cors: reflect, hostname: a.shop.test}
    - {name: b, ip: 10.77.0.21, role: cors, cors: strict, hostname: b.shop.test}
    - {name: c, ip: 10.77.0.22, role: cors, cors: wildcard, hostname: c.shop.test}
    - {name: d, ip: 10.77.0.23, role: cors, cors: strict, hostname: d.shop.test}
selftest:
  - {query: a.shop.test, via: honest, expect: 10.77.0.20}
`
	base, _ := loadText(t, body)
	moved := false
	for off := int64(1000); off <= 5000; off += 1000 {
		s, err := loadTextWith(t, body, Options{SeedOffset: off})
		if err != nil {
			t.Fatal(err)
		}
		set := map[string]bool{}
		for i, h := range s.World.Hosts {
			set[h.IP] = true
			if h.IP != base.World.Hosts[i].IP {
				moved = true
			}
		}
		if len(set) != 4 || !set["10.77.0.20"] || !set["10.77.0.23"] {
			t.Fatalf("addresses must be the same set: %v", set)
		}
		if a, _ := s.Host("a"); s.Selftest[0].Expect != a.IP {
			t.Fatalf("probe must follow its host: %s vs %s", s.Selftest[0].Expect, a.IP)
		}
	}
	if !moved {
		t.Fatal("reseeding never moved a host")
	}
}

func TestPortsAndPathsAreChecked(t *testing.T) {
	base := `id: t/ports
track: ports
world:
  zones:
    - name: shop.test
      records:
        - {name: www, type: A, value: 192.0.2.1}
  resolvers:
    - {name: honest, ip: 10.77.0.2}
  hosts:
    - {name: a, ip: 10.77.0.20, role: ports, ports: ["22 ssh", "8443 https"]}
    - {name: w, ip: 10.77.0.21, role: app, paths: ["/admin/ 401", "/x"], rate_limit: 5}
selftest:
  - {via: a, port: 22, contains: SSH}
`
	s, err := loadText(t, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.OpenPorts()) != 2 || len(s.Contents()) != 2 {
		t.Fatalf("%d ports, %d paths", len(s.OpenPorts()), len(s.Contents()))
	}
	for name, swap := range map[string][2]string{
		"unknown service":  {`"22 ssh"`, `"22 gopher"`},
		"port too high":    {`"8443 https"`, `"70000 https"`},
		"port twice":       {`"8443 https"`, `"22 http"`},
		"path traversal":   {`"/x"`, `"/../etc/passwd"`},
		"path with space":  {`"/x"`, `"/a b c"`},
		"bad status":       {`"/admin/ 401"`, `"/admin/ 999"`},
		"negative limit":   {"rate_limit: 5", "rate_limit: -1"},
		"probe on no host": {"{via: a, port: 22", "{via: nope, port: 22"},
	} {
		body := strings.Replace(base, swap[0], swap[1], 1)
		if body == base {
			t.Fatalf("%s: pattern not found", name)
		}
		if _, err := loadText(t, body); err == nil {
			t.Errorf("%s: scenario was accepted", name)
		}
	}
}

func TestEndpointTruthAndValidation(t *testing.T) {
	num := Endpoint{Path: "/a", Param: "id", Query: "SELECT x FROM t WHERE id = {}", RejectQuotes: true}
	str := Endpoint{Path: "/b", Param: "n", Query: "SELECT x FROM t WHERE n LIKE '%{}%'", RejectQuotes: true}
	inj := func(role string, e Endpoint) bool { ok, _ := e.Verdict(role); return ok }
	if !inj("sqli", num) || inj("sqli", str) || inj("sqli", Endpoint{Query: "x = {}", Safe: true}) {
		t.Fatal("quote rejection protects only quoted values; binding protects everything")
	}
	for name, e := range map[string]Endpoint{
		"two holes":      {Path: "/a", Param: "id", Query: "SELECT x FROM t WHERE a = {} AND b = {}"},
		"stacked":        {Path: "/a", Param: "id", Query: "SELECT x FROM t WHERE a = {}; DROP TABLE t"},
		"not a select":   {Path: "/a", Param: "id", Query: "DELETE FROM t WHERE a = {}"},
		"bad param":      {Path: "/a", Param: "id;x", Query: "SELECT x FROM t WHERE a = {}"},
		"bad path":       {Path: "a", Param: "id", Query: "SELECT x FROM t WHERE a = {}"},
		"value with amp": {Path: "/a", Param: "id", Value: "1&x=2", Query: "SELECT x FROM t WHERE a = {}"},
		"extra repeats":  {Path: "/a", Param: "id", Query: "SELECT x FROM t WHERE a = {}", Extra: []string{"id=2"}},
		"unknown show":   {Path: "/a", Param: "id", Query: "SELECT x FROM t WHERE a = {}", Show: "everything"},
	} {
		if e.validate("sqli") == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestXSSTruth(t *testing.T) {
	for _, c := range []struct {
		context, escape, typ string
		want                 bool
	}{
		{"html", "", "", true},
		{"html", "html", "", false},
		{"html", "angle", "", false},
		{"html", "strip-script", "", true},
		{"html", "none", "text", false},
		{"html", "none", "json", false},
		{"attr", "html", "", false},
		{"attr", "angle", "", true},
		{"attr", "slashes", "", true},
		{"attr-single", "angle", "", true},
		{"attr-unquoted", "html", "", true},
		{"href", "html", "", true},
		{"script", "html", "", false},
		{"script", "angle", "", true},
		{"script", "slashes", "", true},
		{"textarea", "angle", "", false},
		{"textarea", "slashes", "", true},
		{"comment", "html", "", false},
		{"comment", "none", "", true},
	} {
		got, _ := Endpoint{Context: c.context, Escape: c.escape, Type: c.typ}.Verdict("xss")
		if got != c.want {
			t.Errorf("%s escaped %q served as %q: injectable %v, want %v", c.context, c.escape, c.typ, got, c.want)
		}
	}
}

func TestAppEndpointValidation(t *testing.T) {
	good := map[string]Endpoint{
		"xss":  {Path: "/s", Param: "q", Context: "attr", Escape: "angle"},
		"ssti": {Path: "/p", Param: "name", Engine: "jinja2", Template: "<p>Hello {}</p>"},
		"cmdi": {Path: "/f", Param: "f", Command: "ls -l /app/files/{}", Filter: "basic", Show: "exit"},
	}
	for role, e := range good {
		if err := e.validate(role); err != nil {
			t.Errorf("%s: %v", role, err)
		}
	}
	for name, c := range map[string]struct {
		role string
		e    Endpoint
	}{
		"xss without context":  {"xss", Endpoint{Path: "/s", Param: "q"}},
		"xss unknown escape":   {"xss", Endpoint{Path: "/s", Param: "q", Context: "html", Escape: "magic"}},
		"ssti without engine":  {"ssti", Endpoint{Path: "/p", Param: "n", Template: "{}"}},
		"ssti two holes":       {"ssti", Endpoint{Path: "/p", Param: "n", Engine: "mako", Template: "{} {}"}},
		"cmdi multi-line":      {"cmdi", Endpoint{Path: "/f", Param: "f", Command: "ls {}\nid"}},
		"cmdi unknown filter":  {"cmdi", Endpoint{Path: "/f", Param: "f", Command: "ls {}", Filter: "regex"}},
		"cmdi sql show values": {"cmdi", Endpoint{Path: "/f", Param: "f", Command: "ls {}", Show: "rows"}},
	} {
		if c.e.validate(c.role) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for cmd, want := range map[string]bool{
		"cat {}":                    true,
		"cat '{}'":                  true,
		`grep -c "{}" products.txt`: true,
		"ls /app/files/{} > x":      true,
		"cat '/app/files/{}'":       false,
		"cat /app/files/{}":         true,
		`echo "id: {}"`:             false,
	} {
		if got := outsideQuotes(cmd); got != want {
			t.Errorf("%s: outside quotes %v, want %v", cmd, got, want)
		}
	}
	if ok, why := (Endpoint{Command: "ls {}", Filter: "allowlist"}).Verdict("cmdi"); ok || why != "allowlist" {
		t.Error("an allowlist leaves nothing to inject")
	}
	if ok, _ := (Endpoint{Command: "ls {}", Filter: "basic"}).Verdict("cmdi"); !ok {
		t.Error("refusing ; & | still leaves $() and newlines")
	}
}

func TestLFIRedirParamsTruth(t *testing.T) {
	for _, c := range []struct {
		role string
		e    Endpoint
		want bool
		why  string
	}{
		{"lfi", Endpoint{Base: "/srv/docs/"}, true, ""},
		{"lfi", Endpoint{Base: "/srv/docs/", Filter: "strip"}, true, ""},
		{"lfi", Endpoint{Base: "/srv/docs/", Filter: "reject"}, false, "rejects-traversal"},
		{"lfi", Endpoint{Filter: "reject"}, true, ""},
		{"lfi", Endpoint{Base: "/srv/docs/", Filter: "reject", Decode: true}, true, ""},
		{"lfi", Endpoint{Base: "/srv/docs/", Filter: "basename"}, false, "basename"},
		{"redir", Endpoint{Filter: "slash"}, true, ""},
		{"redir", Endpoint{Filter: "suffix"}, true, ""},
		{"redir", Endpoint{Filter: "relative"}, false, "redirects-on-site"},
		{"redir", Endpoint{Filter: "fixed"}, false, "redirects-on-site"},
		{"params", Endpoint{Hidden: []string{"debug content"}}, false, "visible-parameter"},
	} {
		ok, why := c.e.Verdict(c.role)
		if ok != c.want || why != c.why {
			t.Errorf("%s %+v: got %v %q, want %v %q", c.role, c.e, ok, why, c.want, c.why)
		}
	}
	for name, c := range map[string]struct {
		role string
		e    Endpoint
	}{
		"relative base":      {"lfi", Endpoint{Path: "/d", Param: "f", Base: "srv/docs/"}},
		"base with ..":       {"lfi", Endpoint{Path: "/d", Param: "f", Base: "/srv/../etc/"}},
		"suffix with slash":  {"lfi", Endpoint{Path: "/d", Param: "f", Suffix: "/x"}},
		"unknown redirect":   {"redir", Endpoint{Path: "/r", Param: "u", Redirect: "pigeon"}},
		"hidden is visible":  {"params", Endpoint{Path: "/p", Param: "id", Hidden: []string{"id content"}}},
		"hidden no effect":   {"params", Endpoint{Path: "/p", Param: "id", Hidden: []string{"debug"}}},
		"hidden bad effect":  {"params", Endpoint{Path: "/p", Param: "id", Hidden: []string{"debug explode"}}},
		"hidden is an extra": {"params", Endpoint{Path: "/p", Param: "id", Extra: []string{"page=1"}, Hidden: []string{"page reflect"}}},
	} {
		if c.e.validate(c.role) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
