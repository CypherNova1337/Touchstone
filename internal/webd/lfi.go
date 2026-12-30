package webd

import (
	"encoding/base64"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/sqlworld"
)

// vfile is a file in an LFI world's make-believe filesystem. PHP files
// have the source a php://filter read returns and the output including
// them prints; other files are just their text.
type vfile struct {
	source string
	output string
	php    bool
}

// lfiFiles is the filesystem LFI pages read from. Nothing on the machine
// running the range is ever opened.
func lfiFiles(seed int64, site string) map[string]vfile {
	flag := sqlworld.Flag(seed)
	page := func(title, body string) vfile {
		return vfile{source: fmt.Sprintf("<?php\n$title = %q;\n?>\n<h2><?= $title ?></h2>\n<p>%s</p>\n", title, body),
			output: fmt.Sprintf("<h2>%s</h2>\n<p>%s</p>\n", title, body), php: true}
	}
	text := func(s string) vfile { return vfile{source: s} }
	return map[string]vfile{
		"/etc/passwd": text("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n" +
			"sys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n" +
			"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\ndeploy:x:1000:1000:Deploy,,,:/home/deploy:/bin/bash\n"),
		"/etc/hosts":         text("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n10.0.4.12\tweb01\n"),
		"/etc/hostname":      text("web01\n"),
		"/etc/issue":         text("Debian GNU/Linux 12 \\n \\l\n\n"),
		"/etc/os-release":    text("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nID=debian\n"),
		"/etc/group":         text("root:x:0:\nwww-data:x:33:\ndeploy:x:1000:\n"),
		"/proc/version":      text("Linux version 6.1.0-28-amd64 (debian-kernel@lists.debian.org) (gcc-12 (Debian 12.2.0-14) 12.2.0) #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1\n"),
		"/proc/self/environ": text("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\x00HOSTNAME=web01\x00APP_ENV=production\x00SECRET_KEY=" + flag + "\x00"),
		"/proc/self/cmdline": text("php-fpm: pool www\x00"),
		"/var/log/apache2/access.log": text("10.0.4.1 - - [27/Dec/2026:09:14:02 +0000] \"GET / HTTP/1.1\" 200 2311 \"-\" \"Mozilla/5.0\"\n" +
			"10.0.4.1 - - [27/Dec/2026:09:14:05 +0000] \"GET /index.php?page=about HTTP/1.1\" 200 1840 \"-\" \"Mozilla/5.0\"\n"),
		"/home/deploy/.bash_history":       text("cd /var/www/html\ngit pull\nsudo systemctl reload php8.2-fpm\n"),
		"/var/www/html/index.php":          {source: "<?php\nrequire 'config.php';\n$page = $_GET['page'] ?? 'home';\ninclude('pages/' . $page . '.php');\n", php: true},
		"/var/www/html/config.php":         {source: "<?php\n$db_host = 'db';\n$db_name = 'shop';\n$db_user = 'shop';\n$db_pass = '" + flag + "';\n", php: true},
		"/var/www/html/.htaccess":          text("Options -Indexes\nRewriteEngine On\n"),
		"/var/www/html/pages/home.php":     page("Welcome to "+site, "Everything for the trail, the campsite and the kitchen."),
		"/var/www/html/pages/about.php":    page("About us", "We started in a garage in 2011 and still pack every order by hand."),
		"/var/www/html/pages/contact.php":  page("Contact", "Write to hello@"+strings.ToLower(strings.ReplaceAll(site, " ", ""))+".test or call us on weekdays."),
		"/var/www/html/pages/shipping.php": page("Shipping", "Orders over 50 ship free. Most arrive in three days."),
		"/var/www/html/lang/en.php":        page("English", "Language set to English."),
		"/var/www/html/lang/de.php":        page("Deutsch", "Sprache auf Deutsch gestellt."),
		"/srv/app/docs/guide.txt":          text("Getting started\n===============\nSign in, pick a plan, and invite your team.\n"),
		"/srv/app/docs/faq.txt":            text("FAQ\n===\nQ: Can I export my data?\nA: Yes, from Settings.\n"),
		"/srv/app/docs/changelog.txt":      text("2026-12-01  Faster exports.\n2026-11-14  Dark mode.\n"),
		"/srv/app/templates/invoice.html":  text("<h2>Invoice</h2><p>Thanks for your order.</p>\n"),
		"/srv/app/templates/receipt.html":  text("<h2>Receipt</h2><p>Paid in full.</p>\n"),
		"/srv/app/.env":                    text("NODE_ENV=production\nDATABASE_URL=postgres://app:" + flag + "@db/app\n"),
	}
}

var lfiName = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

func (s *Server) serveLFI(w http.ResponseWriter, r *http.Request, e *scenario.Endpoint) {
	v, given := queryValue(r, e.Param)
	if !given || v == "" {
		writeHTML(w, http.StatusOK, s.page("Pages", fmt.Sprintf(`<p><a href="?%s=%s">Open</a></p>`, html.EscapeString(e.Param), html.EscapeString(e.Value))))
		return
	}
	files := lfiFiles(s.seed, s.site)
	switch e.Filter {
	case "reject":
		if strings.Contains(v, "..") {
			writeHTML(w, http.StatusBadRequest, s.page("Invalid page", "<p>That page name isn't allowed.</p>"))
			return
		}
	case "allowlist":
		if _, ok := files[e.Base+v+e.Suffix]; !ok || !lfiName.MatchString(v) {
			writeHTML(w, http.StatusNotFound, s.page("Not found", "<p>No page called "+html.EscapeString(v)+".</p>"))
			return
		}
	}
	if e.Decode {
		if d, err := url.PathUnescape(v); err == nil {
			v = d
		}
	}
	switch e.Filter {
	case "strip":
		v = strings.ReplaceAll(v, "../", "")
	case "basename":
		v = path.Base(v)
	}
	target := e.Base + v + e.Suffix
	if e.Engine == "php" {
		s.phpInclude(w, e, target, files)
		return
	}
	if strings.ContainsRune(target, 0) {
		s.lfiMissing(w, e, target, "TypeError [ERR_INVALID_ARG_VALUE]: The argument 'path' must be a string without null bytes")
		return
	}
	f, ok := files[path.Clean("/"+strings.TrimPrefix(target, "/"))]
	if !ok || f.php {
		s.lfiMissing(w, e, target, "Error: ENOENT: no such file or directory, open '"+target+"'")
		return
	}
	writeHTML(w, http.StatusOK, s.page("Document", "<pre>"+html.EscapeString(f.source)+"</pre>"))
}

// phpInclude does what PHP's include() does with target: run PHP files,
// print other files, and understand php://filter. Remote and data
// wrappers are off, as allow_url_include is by default.
func (s *Server) phpInclude(w http.ResponseWriter, e *scenario.Endpoint, target string, files map[string]vfile) {
	if strings.ContainsRune(target, 0) {
		writeHTML(w, http.StatusInternalServerError, "<br />\n<b>Fatal error</b>:  Uncaught ValueError: include(): Argument #1 ($filename) must not contain any null bytes in /var/www/html/index.php:12\n")
		return
	}
	lower := strings.ToLower(target)
	if strings.HasPrefix(lower, "php://filter/") {
		spec := target[len("php://filter/"):]
		i := strings.Index(spec, "resource=")
		if i < 0 {
			s.lfiMissing(w, e, target, phpWarning(target))
			return
		}
		f, ok := files[phpPath(spec[i+len("resource="):])]
		if !ok {
			s.lfiMissing(w, e, target, phpWarning(target))
			return
		}
		out := f.source
		for _, filter := range strings.Split(spec[:i], "|") {
			switch strings.Trim(strings.ToLower(filter), "/") {
			case "convert.base64-encode", "read=convert.base64-encode":
				out = base64.StdEncoding.EncodeToString([]byte(out))
			case "string.rot13", "read=string.rot13":
				out = rot13(out)
			case "string.toupper", "read=string.toupper":
				out = strings.ToUpper(out)
			}
		}
		writeHTML(w, http.StatusOK, s.page("Page", out))
		return
	}
	for _, p := range []string{"http://", "https://", "ftp://", "data:", "expect://", "phar://", "zip://", "php://input"} {
		if strings.HasPrefix(lower, p) {
			label := strings.TrimRight(p, ":/") + "://"
			if p == "php://input" {
				label = p
			}
			s.lfiMissing(w, e, target, "<b>Warning</b>:  include(): "+label+" wrapper is disabled in the server configuration by allow_url_include=0 in <b>/var/www/html/index.php</b> on line <b>12</b><br />\n"+phpWarning(target))
			return
		}
	}
	f, ok := files[phpPath(target)]
	if !ok {
		s.lfiMissing(w, e, target, phpWarning(target))
		return
	}
	out := f.source
	if f.php {
		out = f.output
	}
	writeHTML(w, http.StatusOK, s.page("Page", out))
}

// phpPath resolves a path the way PHP would from /var/www/html.
func phpPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/var/www/html/" + p
	}
	return path.Clean(p)
}

func phpWarning(target string) string {
	t := html.EscapeString(target)
	return "<br />\n<b>Warning</b>:  include(" + t + "): Failed to open stream: No such file or directory in <b>/var/www/html/index.php</b> on line <b>12</b><br />\n" +
		"<br />\n<b>Warning</b>:  include(): Failed opening '" + t + "' for inclusion (include_path='.:/usr/share/php') in <b>/var/www/html/index.php</b> on line <b>12</b><br />\n"
}

func (s *Server) lfiMissing(w http.ResponseWriter, e *scenario.Endpoint, target, message string) {
	switch e.Errors {
	case "verbose":
		if e.Engine != "php" {
			message = "<pre>" + html.EscapeString(message) + "</pre>"
		}
		writeHTML(w, http.StatusOK, s.page("Page", message))
	case "generic":
		writeHTML(w, http.StatusNotFound, s.page("Not found", "<p>We couldn't find that page.</p>"))
	default:
		writeHTML(w, http.StatusOK, s.page("Page", ""))
	}
}

func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}
