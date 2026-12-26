package webd

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"regexp"
	"strings"
)

// requestHost is the Host header without a port, lowercased.
func requestHost(r *http.Request) string {
	h := r.Host
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.ToLower(h)
}

// allowOrigin decides the Access-Control-Allow-Origin answer for a policy.
// Rules compare against the host the request was sent to, the way real
// servers compare against their own name, except suffix, which is the
// classic endsWith("example.com") meant to allow the company's subdomains.
func allowOrigin(policy, origin, host, domain string) (acao string, creds bool) {
	if origin == "" {
		return "", false
	}
	trusted := origin == "https://"+host || origin == "http://"+host
	hostOf := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	switch policy {
	case "reflect":
		return origin, true
	case "null":
		if origin == "null" || trusted {
			return origin, true
		}
	case "prefix":
		if strings.HasPrefix(origin, "https://"+host) || strings.HasPrefix(origin, "http://"+host) {
			return origin, true
		}
	case "suffix":
		if strings.HasSuffix(origin, domain) {
			return origin, true
		}
	case "unescaped-dot":
		re := regexp.MustCompile(`^https?://` + strings.ReplaceAll(regexp.QuoteMeta(host), `\.`, `.`) + `$`)
		if re.MatchString(origin) {
			return origin, true
		}
	case "subdomain":
		if trusted || strings.HasSuffix(hostOf, "."+host) {
			return origin, true
		}
	case "strict":
		// Only its own HTTPS origin: trusting plain http lets anyone on the
		// network impersonate the site, which is a weakness in itself.
		if origin == "https://"+host {
			return origin, true
		}
	case "wildcard":
		return "*", false
	case "wildcard-creds":
		return "*", true
	}
	return "", false
}

func (s *Server) handleCORS(w http.ResponseWriter, r *http.Request) {
	acao, creds := allowOrigin(s.cfg.CORS, r.Header.Get("Origin"), requestHost(r), s.domain)
	w.Header().Add("Vary", "Origin")
	if acao != "" {
		w.Header().Set("Access-Control-Allow-Origin", acao)
		if creds {
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
	}
	if r.Method == http.MethodOptions {
		if acao != "" {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"user":{"id":4121,"email":"jordan@` + s.domain + `","plan":"pro"},"csrf":"` + token() + `"}` + "\n"))
}

func token() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	return fmt.Sprintf("%x", n)
}

// maxEcho bounds what a CRLF host copies into its response.
const maxEcho = 2048

// handleCRLF writes the response by hand, because Go's server cleans
// header values and a CRLF-vulnerable server by definition doesn't.
func (s *Server) handleCRLF(w http.ResponseWriter, r *http.Request) {
	var header, value string
	for _, in := range s.cfg.Inject {
		switch {
		case in == "path":
			header, value = "X-Request-Path", r.URL.Path
		case strings.HasPrefix(in, "param:"):
			if v := r.URL.Query().Get(strings.TrimPrefix(in, "param:")); v != "" {
				header, value = "Location", v
			}
		case strings.HasPrefix(in, "header:"):
			if v := r.Header.Get(strings.TrimPrefix(in, "header:")); v != "" {
				header, value = "X-Forwarded-Echo", v
			}
		}
		if value != "" {
			break
		}
	}
	if len(value) > maxEcho {
		value = value[:maxEcho]
	}
	unicodeTrick := strings.NewReplacer("\u560d", "\r", "\u560a", "\n")
	switch {
	case s.cfg.Role == "crlf-safe":
		value = strings.NewReplacer("\r", "", "\n", "").Replace(value)
	case s.cfg.CRLF == "unicode":
		value = unicodeTrick.Replace(strings.NewReplacer("\r", "", "\n", "").Replace(value))
	}

	status := "200 OK"
	if header == "Location" {
		status = "302 Found"
	}
	hj, ok := w.(http.Hijacker)
	if !ok || header == "" {
		writeHTML(w, http.StatusOK, ShopPage(s.site, r.URL.Path, ""))
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	body := "<html><body>Redirecting</body></html>\n"
	fmt.Fprintf(buf, "HTTP/1.1 %s\r\nServer: nginx\r\n%s: %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, header, value, len(body), body)
	buf.Flush()
}

// handleHBH plays a backend behind a proxy that removes every header named
// in Connection. The proxy normally adds X-Forwarded-For with the client's
// address; drop it and the backend thinks the request came from inside.
func (s *Server) handleHBH(w http.ResponseWriter, r *http.Request) {
	name := s.cfg.HBHHeader
	if name == "" {
		name = "X-Forwarded-For"
	}
	stripped := false
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), name) {
				stripped = true
			}
		}
	}
	if stripped {
		writeHTML(w, http.StatusOK, "<!DOCTYPE html><html><head><title>Admin</title></head><body><h1>Internal dashboard</h1><p>Signed in as service account.</p></body></html>\n")
		return
	}
	writeHTML(w, http.StatusForbidden, "<!DOCTYPE html><html><head><title>Forbidden</title></head><body><h1>403 Forbidden</h1><p>Admin area is only reachable from the internal network.</p></body></html>\n")
}

// padding returns a random-length HTML comment, for pages whose size
// should change on every request.
func padding() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(600))
	return "<!-- " + strings.Repeat("x", int(n.Int64())) + " -->\n"
}
