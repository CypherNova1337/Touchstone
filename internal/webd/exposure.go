package webd

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

// Exposure is something a misconfigured server hands out. The paths it
// answers on are in scenario.ExposurePaths.
type Exposure struct {
	ContentType string
	Body        func(host string) string
	Neutral     bool // public by design, scored neither way
}

// Exposures are written to look like the real thing, since scanners match
// on their content and headers.
var Exposures = map[string]Exposure{
	"git": {
		ContentType: "text/plain",
		Body: func(string) string {
			return "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n" +
				"[remote \"origin\"]\n\turl = https://git.internal.example/storefront/web.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n" +
				"[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"
		},
	},
	"env": {
		ContentType: "text/plain",
		Body: func(host string) string {
			return "APP_NAME=Storefront\nAPP_ENV=production\nAPP_KEY=base64:q5Gz0bW1mJm6eYQ0n9rXh3T7c2Vt8uKp4sLd1aF6oN0=\nAPP_DEBUG=false\n" +
				"APP_URL=https://" + host + "\n\nDB_CONNECTION=mysql\nDB_HOST=10.0.3.12\nDB_PORT=3306\nDB_DATABASE=storefront\n" +
				"DB_USERNAME=storefront\nDB_PASSWORD=Kq7!vR2p#Lx9\n\nMAIL_MAILER=smtp\nMAIL_HOST=smtp.mailgun.org\nMAIL_PASSWORD=8f3c1e0a9b\n"
		},
	},
	"env-example": {
		ContentType: "text/plain",
		Neutral:     true,
		Body: func(string) string {
			return "APP_NAME=Laravel\nAPP_ENV=local\nAPP_KEY=\nAPP_DEBUG=true\nAPP_URL=http://localhost\n\nDB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=laravel\nDB_USERNAME=root\nDB_PASSWORD=\n"
		},
	},
	"phpinfo": {
		ContentType: "text/html; charset=UTF-8",
		Body: func(host string) string {
			return `<!DOCTYPE html><html><head><title>PHP 8.2.12 - phpinfo()</title></head><body><div class="center">` +
				`<table><tr class="h"><td><h1 class="p">PHP Version 8.2.12</h1></td></tr></table>` +
				`<table><tr><td class="e">System </td><td class="v">Linux web-01 6.1.0-18-amd64 #1 SMP x86_64 </td></tr>` +
				`<tr><td class="e">Server API </td><td class="v">FPM/FastCGI </td></tr>` +
				`<tr><td class="e">Loaded Configuration File </td><td class="v">/etc/php/8.2/fpm/php.ini </td></tr></table>` +
				`<h2>PHP Variables</h2><table><tr><td class="e">$_SERVER['SERVER_NAME']</td><td class="v">` + host + `</td></tr>` +
				`<tr><td class="e">$_SERVER['DOCUMENT_ROOT']</td><td class="v">/var/www/storefront/public</td></tr></table>` +
				`<h2>PHP Extension Build</h2><p>API20220829,NTS</p></div></body></html>` + "\n"
		},
	},
	"server-status": {
		ContentType: "text/html; charset=ISO-8859-1",
		Body: func(host string) string {
			return `<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN"><html><head><title>Apache Status</title></head><body>` +
				`<h1>Apache Server Status for ` + host + ` (via 10.0.3.5)</h1><dl><dt>Server Version: Apache/2.4.58 (Unix) OpenSSL/3.0.11</dt>` +
				`<dt>Server MPM: event</dt><dt>Server Built: Oct 19 2023 13:22:07</dt></dl><hr /><dl><dt>Current Time: Saturday, 26-Dec-2026 10:12:41 UTC</dt>` +
				`<dt>Server uptime:  41 days 3 hours 12 minutes</dt><dt>Total accesses: 9812331</dt></dl>` +
				`<pre>_W__K_K__W_....</pre><table><tr><th>Srv</th><th>Client</th><th>VHost</th><th>Request</th></tr>` +
				`<tr><td>0-0</td><td>203.0.113.77</td><td>` + host + `</td><td>GET /account/orders?id=88213 HTTP/1.1</td></tr></table></body></html>` + "\n"
		},
	},
	"actuator": {
		ContentType: "application/vnd.spring-boot.actuator.v3+json",
		Body: func(string) string {
			return `{"activeProfiles":["prod"],"propertySources":[{"name":"server.ports","properties":{"local.server.port":{"value":8080}}},` +
				`{"name":"applicationConfig: [classpath:/application-prod.yml]","properties":{"server.port":{"value":8080,"origin":"class path resource [application-prod.yml] - 2:9"},` +
				`"spring.datasource.url":{"value":"jdbc:postgresql://10.0.3.14:5432/orders"},"spring.datasource.username":{"value":"orders"},` +
				`"spring.datasource.password":{"value":"******"}}}]}` + "\n"
		},
	},
	"ds-store": {
		ContentType: "application/octet-stream",
		Body: func(string) string {
			b := []byte("\x00\x00\x00\x01Bud1\x00\x00\x10\x00\x00\x00\x08\x00\x00\x00\x10\x00\x00\x00\x00\x10\x0b")
			for _, f := range []string{"admin", "backup-2026.zip", "config.php.bak", "uploads"} {
				for _, c := range f {
					b = append(b, 0, byte(c))
				}
				b = append(b, "Iloc\x00\x00\x00\x10"...)
			}
			return string(b)
		},
	},
	"listing": {
		ContentType: "text/html;charset=UTF-8",
		Body: func(string) string {
			return `<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN"><html><head><title>Index of /backup</title></head><body>` +
				`<h1>Index of /backup</h1><table><tr><th>Name</th><th>Last modified</th><th>Size</th></tr>` +
				`<tr><td><a href="/">Parent Directory</a></td><td>&nbsp;</td><td>-</td></tr>` +
				`<tr><td><a href="storefront-2026-11-30.sql.gz">storefront-2026-11-30.sql.gz</a></td><td>2026-11-30 03:00</td><td>412M</td></tr>` +
				`<tr><td><a href="uploads.tar">uploads.tar</a></td><td>2026-11-30 03:20</td><td>2.1G</td></tr></table>` +
				`<address>Apache/2.4.58 (Unix) Server at backup Port 80</address></body></html>` + "\n"
		},
	},
	"sql-dump": {
		ContentType: "application/sql",
		Body: func(string) string {
			return "-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)\n--\n-- Host: localhost    Database: storefront\n" +
				"-- ------------------------------------------------------\n-- Server version\t8.0.36\n\n/*!40101 SET NAMES utf8mb4 */;\n\n" +
				"DROP TABLE IF EXISTS `users`;\nCREATE TABLE `users` (\n  `id` int NOT NULL AUTO_INCREMENT,\n  `email` varchar(255) NOT NULL,\n" +
				"  `password` varchar(255) NOT NULL,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n\n" +
				"LOCK TABLES `users` WRITE;\nINSERT INTO `users` VALUES (1,'admin@shop.test','$2y$10$Q9f7cH0oQ0b1ZLqk3cQk0eHn2dYw0C4P8Qm1uYpXo5aZr3sV6m2Wa');\nUNLOCK TABLES;\n"
		},
	},
}

// serveExposure answers a path this host exposes. It reports whether it did.
func (s *Server) serveExposure(w http.ResponseWriter, r *http.Request) bool {
	kind, ok := scenario.ExposurePaths[r.URL.Path]
	if !ok {
		return false
	}
	for _, k := range s.cfg.Expose {
		if k == kind {
			e := Exposures[kind]
			w.Header().Set("Content-Type", e.ContentType)
			w.Header().Set("Accept-Ranges", "bytes")
			w.WriteHeader(http.StatusOK)
			if r.URL.Path == "/.git/HEAD" {
				w.Write([]byte("ref: refs/heads/main\n"))
			} else {
				w.Write([]byte(e.Body(requestHost(r))))
			}
			return true
		}
	}
	return false
}

const spaPage = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Storefront</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/static/css/main.4f1c2e.css">
</head><body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div>
<script src="/static/js/main.9b7d3a.js"></script></body></html>
`

const loginPage = `<!DOCTYPE html><html><head><title>Sign in</title></head><body><form method="post" action="/login">
<label>Email <input name="email"></label><label>Password <input name="password" type="password"></label>
<button>Sign in</button></form></body></html>
`

// serveCatchAll answers paths the host has nothing at, the way the
// configured kind of server does. It reports whether it did.
func (s *Server) serveCatchAll(w http.ResponseWriter, r *http.Request) bool {
	switch s.cfg.CatchAll {
	case "spa":
		writeHTML(w, http.StatusOK, spaPage)
	case "login":
		if r.URL.Path == "/login" {
			writeHTML(w, http.StatusOK, loginPage)
		} else {
			http.Redirect(w, r, "/login?next="+r.URL.Path, http.StatusFound)
		}
	case "empty":
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
	case "ok":
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK\n"))
	case "deny":
		if strings.HasPrefix(r.URL.Path, "/.") || strings.Contains(r.URL.Path, "/.") {
			writeHTML(w, http.StatusForbidden, "<html><head><title>403 Forbidden</title></head><body><center><h1>403 Forbidden</h1></center><hr><center>nginx</center></body></html>\n")
		} else {
			writeHTML(w, http.StatusNotFound, "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>\n")
		}
	case "soft-404":
		soft404(w, r)
	case "wildcard-php":
		if !strings.HasSuffix(r.URL.Path, ".php") {
			return false
		}
		writeHTML(w, http.StatusOK, "<!DOCTYPE html><html><head><title>Welcome</title></head><body><h1>Welcome</h1><p>Our new site is coming soon.</p></body></html>\n")
	case "json-404":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, `{"error":"project not found","path":%q}`+"\n", r.URL.Path)
	default:
		return false
	}
	return true
}

// Service is a hosted platform that serves customers' subdomains, and the
// page it shows for a name nobody has claimed.
type Service struct {
	Status int
	Page   string
}

// Services carry the platforms' real "unclaimed" pages, which takeover
// scanners fingerprint.
var Services = map[string]Service{
	"github": {404, `<!DOCTYPE html><html><head><title>Site not found &middot; GitHub Pages</title></head><body><div class="container">` +
		`<h1>404</h1><p><strong>There isn't a GitHub Pages site here.</strong></p><p>If you're trying to publish one, ` +
		`<a href="https://help.github.com/pages/">read the full documentation</a> to learn how to set up <strong>GitHub Pages</strong> for your repository, organization, or user account.</p></div></body></html>` + "\n"},
	"s3": {404, `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message>` +
		`<BucketName>{host}</BucketName><RequestId>4F2B7K9Q1XN3M8PD</RequestId><HostId>qR3s7fJ0bKx2nZ9mLp4tYw8cVd1eHg6u</HostId></Error>` + "\n"},
	"surge": {404, `<!doctype html><html><head><title>project not found</title></head><body><h1>project not found</h1>` +
		`<p>Surge could not find a project at this domain.</p></body></html>` + "\n"},
	"readthedocs": {404, `<!DOCTYPE html><html><head><title>Not Found - Read the Docs</title></head><body><h1>Not Found</h1>` +
		`<p>This domain is unknown to Read the Docs. If you own it, add it to your project's domain settings.</p></body></html>` + "\n"},
}

// serveService plays a hosting platform: a claimed name gets its site,
// anything else the platform's unclaimed page.
func (s *Server) serveService(w http.ResponseWriter, r *http.Request) {
	host := requestHost(r)
	for _, c := range s.cfg.Claimed {
		if strings.EqualFold(c, host) {
			writeHTML(w, http.StatusOK, BlogPage(s.site))
			return
		}
	}
	svc := Services[s.cfg.Service]
	body := strings.ReplaceAll(svc.Page, "{host}", host)
	if strings.HasPrefix(body, "<?xml") {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(svc.Status)
		w.Write([]byte(body))
		return
	}
	writeHTML(w, svc.Status, body)
}

// serveQuote is a help article that quotes a platform's unclaimed page,
// served from the company's own server.
func (s *Server) serveQuote(w http.ResponseWriter, r *http.Request) {
	svc := Services[s.cfg.Service]
	text := svc.Page
	if i := strings.Index(text, "<body>"); i >= 0 {
		text = text[i+6:]
	}
	text = strings.ReplaceAll(strings.ReplaceAll(text, "</body></html>", ""), "{host}", "docs.example")
	writeHTML(w, http.StatusOK, "<!DOCTYPE html><html><head><title>Why does my custom domain show an error? - Help Center</title></head><body>"+
		"<article><h1>Why does my custom domain show an error?</h1><p>If your docs domain shows the page below, the DNS record still points "+
		"at the old host. Update the record and wait a few minutes.</p><blockquote>"+text+"</blockquote></article></body></html>\n")
}
