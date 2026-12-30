package webd

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/selftest"
	"github.com/CypherNova1337/touchstone/internal/trace"
)

// Stats is written to the log file when the server stops.
type Stats struct {
	Host       string `json:"host"`
	Requests   int    `json:"requests"`
	HTTPS      int    `json:"https"`
	WithDomain int    `json:"with_target_host_header"`
	Callbacks  int    `json:"callbacks_made"`
}

type Server struct {
	seed     int64
	app      http.Handler // ssti and cmdi: the sandboxed app behind a Unix socket
	dbAddr   string
	dbOnce   sync.Once
	db       *sql.DB
	dbErr    error
	trace    *trace.Log
	window   time.Time
	inWindow int
	cfg      scenario.WebHost
	site     string
	domain   string
	dyn      bool
	delay    time.Duration

	mu    sync.Mutex
	stats Stats

	resolver      string
	dial          func(ctx context.Context, network, addr string) (net.Conn, error)
	callbackDelay time.Duration
	callbacks     int
	sem           chan struct{}
	done          chan struct{}

	servers []*http.Server
	addrs   [2]string
}

func New(s *scenario.Scenario, h scenario.WebHost) *Server {
	d, _ := time.ParseDuration(h.Delay)
	cd, _ := time.ParseDuration(h.CallbackDelay)
	srv := &Server{
		cfg:           h,
		seed:          s.Seed,
		site:          s.World.Site.Name,
		domain:        s.Input.Domain,
		dyn:           s.World.Site.Dynamic,
		delay:         d,
		stats:         Stats{Host: h.Name},
		callbackDelay: cd,
		sem:           make(chan struct{}, concurrentCallback),
		done:          make(chan struct{}),
		trace:         trace.New(h.Name),
	}
	if trusted := s.TrustedResolvers(); len(trusted) > 0 {
		srv.resolver = net.JoinHostPort(trusted[0].IP, "53")
	}
	return srv
}

// Start serves plain HTTP on httpAddr and HTTPS on httpsAddr. An empty
// address, or a role that doesn't listen, skips that listener.
func (s *Server) Start(httpAddr, httpsAddr string) error {
	if !s.cfg.Listens() {
		return nil
	}
	if httpAddr != "" {
		ln, err := net.Listen("tcp", httpAddr)
		if err != nil {
			return err
		}
		s.addrs[0] = ln.Addr().String()
		srv := s.httpServer()
		s.servers = append(s.servers, srv)
		go srv.Serve(ln)
	}
	if httpsAddr != "" && !s.cfg.NoHTTPS {
		cert, err := s.certificate()
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", httpsAddr)
		if err != nil {
			return err
		}
		s.addrs[1] = ln.Addr().String()
		srv := s.httpServer()
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		s.servers = append(s.servers, srv)
		go srv.ServeTLS(ln, "", "")
	}
	return nil
}

// httpServer bounds every connection, so a hostile tool can't hold the
// range's servers open or feed them endless headers.
func (s *Server) httpServer() *http.Server {
	return &http.Server{
		Handler:           http.HandlerFunc(s.traced),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      s.delay + s.writeLimit(),
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// Addrs returns the HTTP and HTTPS listen addresses ("" if not listening).
func (s *Server) Addrs() (string, string) { return s.addrs[0], s.addrs[1] }

func (s *Server) Stop() {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, srv := range s.servers {
		srv.Shutdown(ctx)
	}
	if s.db != nil {
		s.db.Close()
	}
}

func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

func (s *Server) WriteStats(path string) error {
	b, err := json.MarshalIndent(s.Stats(), "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return s.trace.WriteFile(trace.PathFor(path))
}

// recorder notes the status and size of a response for the trace. It
// passes Hijack through, since CRLF hosts write their responses by hand.
type recorder struct {
	http.ResponseWriter
	code, n int
}

func (r *recorder) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.n += n
	return n, err
}

func (r *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("hijacking not supported")
	}
	r.code = -1
	return h.Hijack()
}

func (s *Server) traced(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(selftest.ProbeHeader) != "" {
		s.handle(w, r)
		return
	}
	rec := &recorder{ResponseWriter: w}
	s.handle(rec, r)
	code := strconv.Itoa(rec.code)
	switch rec.code {
	case -1:
		code = "raw"
	case 0:
		code = "none"
	}
	s.trace.Add(trace.Event{Kind: "http", From: r.RemoteAddr, Name: requestHost(r), Type: r.Method,
		Path: r.URL.RequestURI(), Code: code, Bytes: rec.n})
}

func (s *Server) certificate() (tls.Certificate, error) {
	names := s.cfg.Cert
	if len(names) == 0 {
		switch s.cfg.Role {
		case "front", "origin":
			names = []string{s.domain}
		default:
			names = []string{s.cfg.Name + ".hosting.example"}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func (s *Server) count(r *http.Request) {
	if r.Header.Get(selftest.ProbeHeader) != "" {
		return
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	s.mu.Lock()
	s.stats.Requests++
	if r.TLS != nil {
		s.stats.HTTPS++
	}
	if strings.EqualFold(host, s.domain) {
		s.stats.WithDomain++
	}
	s.mu.Unlock()
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.count(r)
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-r.Context().Done():
			return
		}
	}
	w.Header().Set("Server", "nginx")
	// Like nginx's default merge_slashes, so /x and //x are the same file.
	for strings.Contains(r.URL.Path, "//") {
		r.URL.Path = strings.ReplaceAll(r.URL.Path, "//", "/")
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}

	if s.handleOAST(w, r) {
		return
	}
	if r.Header.Get(selftest.ProbeHeader) == "" && s.limited() {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "429 Too Many Requests", http.StatusTooManyRequests)
		return
	}
	if len(s.cfg.Expose) > 0 && s.serveExposure(w, r) {
		return
	}
	if len(s.cfg.Paths) > 0 && s.serveContent(w, r) {
		return
	}
	if s.serveCatchAll(w, r) {
		return
	}
	switch s.cfg.Role {
	case "sqli", "xss", "ssti", "cmdi", "lfi", "redir", "params":
		s.serveApp(w, r)
		return
	case "service":
		s.serveService(w, r)
		return
	case "quote":
		s.serveQuote(w, r)
		return
	case "cors":
		s.handleCORS(w, r)
		return
	case "crlf", "crlf-safe":
		s.handleCRLF(w, r)
		return
	case "hbh":
		s.handleHBH(w, r)
		return
	}
	switch s.cfg.Role {
	case "redirect":
		http.Redirect(w, r, s.cfg.RedirectTo, http.StatusMovedPermanently)
		return
	case "default":
		page := defaultPage
		if s.cfg.Jitter {
			page += padding()
		}
		writeHTML(w, http.StatusOK, page)
		return
	case "unrelated":
		writeHTML(w, http.StatusOK, BlogPage(s.cfg.Site))
		return
	}

	site := s.site
	if s.cfg.Role == "lookalike" {
		site = s.cfg.Site
	}
	if s.cfg.VhostOnly && !strings.EqualFold(host, s.domain) {
		writeHTML(w, http.StatusOK, defaultPage)
		return
	}
	if s.cfg.HTTPSOnly && r.TLS == nil {
		http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusMovedPermanently)
		return
	}
	home := "/"
	if s.cfg.RootRedirect != "" {
		home = s.cfg.RootRedirect
		if r.URL.Path == "/" {
			http.Redirect(w, r, home, http.StatusFound)
			return
		}
	}
	if r.URL.Path != home {
		writeHTML(w, http.StatusNotFound, notFoundPage(site))
		return
	}
	extra := ""
	if s.dyn {
		tok := make([]byte, 16)
		rand.Read(tok)
		extra = fmt.Sprintf("  <meta name=\"csrf-token\" content=\"%s\">\n  <meta name=\"rendered\" content=\"%s\">\n",
			hex.EncodeToString(tok), time.Now().UTC().Format(time.RFC3339Nano))
	}
	if s.cfg.Jitter {
		extra += padding()
	}
	writeHTML(w, http.StatusOK, ShopPage(site, home, extra))
}

func writeHTML(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	w.Write([]byte(body))
}

// WriteTrace saves what the tool did to this server.
func (s *Server) WriteTrace(path string) error { return s.trace.WriteFile(path) }

// writeLimit is how long a response may take. App pages get what a proxy
// in front of a real app usually allows, so time-based checks that verify
// with long delays can finish.
func (s *Server) writeLimit() time.Duration {
	if scenario.AppRoles[s.cfg.Role] {
		return 75 * time.Second
	}
	return 30 * time.Second
}
