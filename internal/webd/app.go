package webd

import (
	"context"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

// SetApp points a template or command injection host at the sandboxed app
// that renders its pages, listening on a Unix socket.
func (s *Server) SetApp(socket string) {
	backend := &url.URL{Scheme: "http", Host: "app"}
	s.app = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(backend)
			r.Out.Host = r.In.Host
			r.Out.URL.RawQuery = r.In.URL.RawQuery // keep pairs with raw ";", which the proxy drops
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
			MaxConnsPerHost:       maxQueries,
			ResponseHeaderTimeout: 70 * time.Second,
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			writeHTML(w, http.StatusBadGateway, s.page("Bad gateway", "<p>The application isn't responding.</p>"))
		},
	}
}

func (s *Server) proxyApp(w http.ResponseWriter, r *http.Request) {
	if s.app == nil {
		writeHTML(w, http.StatusBadGateway, s.page("Bad gateway", "<p>The application isn't responding.</p>"))
		return
	}
	s.app.ServeHTTP(w, r)
}

// queryValue reads a parameter the way PHP or Flask would: pairs split on
// "&" only, so a raw ";" in a value is kept rather than dropping the pair
// as Go's own parser does.
func queryValue(r *http.Request, name string) (string, bool) {
	for _, pair := range strings.Split(r.URL.RawQuery, "&") {
		k, v, _ := strings.Cut(pair, "=")
		if k, err := url.QueryUnescape(k); err != nil || k != name {
			continue
		}
		if v, err := url.QueryUnescape(v); err == nil {
			return v, true
		}
		return strings.ReplaceAll(v, "+", " "), true
	}
	return "", false
}
