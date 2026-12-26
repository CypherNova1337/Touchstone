// Package oastd is a callback collector that speaks the interactsh
// protocol, so real interactsh clients can register with it, receive
// payload domains and poll for interactions. It also keeps its own record
// of every callback, which is how Touchstone knows who really called back.
package oastd

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

const (
	idLength      = 20 // interactsh's correlation ID length
	nonceLength   = 13
	maxSessions   = 64
	maxPerSession = 5000
	maxLogged     = 20000
)

// Interaction is the record interactsh clients expect.
type Interaction struct {
	Protocol      string    `json:"protocol"`
	UniqueID      string    `json:"unique-id"`
	FullID        string    `json:"full-id"`
	QType         string    `json:"q-type,omitempty"`
	RawRequest    string    `json:"raw-request,omitempty"`
	RemoteAddress string    `json:"remote-address"`
	Timestamp     time.Time `json:"timestamp"`
}

// Callback is Touchstone's own record of one interaction.
type Callback struct {
	Protocol string    `json:"protocol"`
	FullID   string    `json:"full_id"`
	From     string    `json:"from"`
	At       time.Time `json:"at"`
}

type Stats struct {
	Host      string     `json:"host"`
	Sessions  int        `json:"sessions"`
	Polls     int        `json:"polls"`
	Callbacks []Callback `json:"callbacks"`
}

type session struct {
	secret  string
	aesKey  []byte
	wrapped string // aesKey encrypted for the client, base64
	pending []string
}

type Server struct {
	cfg    scenario.WebHost
	domain string
	ip     string

	mu       sync.Mutex
	sessions map[string]*session
	stats    Stats

	httpSrv []*http.Server
	dnsSrv  []*dns.Server
	addrs   map[int]string
}

func New(s *scenario.Scenario, h scenario.WebHost) *Server {
	return &Server{
		cfg:      h,
		domain:   scenario.Canon(h.Domain),
		ip:       h.IP,
		sessions: map[string]*session{},
		stats:    Stats{Host: h.Name, Callbacks: []Callback{}},
		addrs:    map[int]string{},
	}
}

// Start serves the API and HTTP callbacks on httpAddr and httpsAddr, and
// DNS callbacks on dnsAddr. answerIP is the address DNS answers point at;
// empty means the host's scenario address.
func (s *Server) Start(httpAddr, httpsAddr, dnsAddr, answerIP string) error {
	if answerIP != "" {
		s.ip = answerIP
	}
	mux := http.HandlerFunc(s.handleHTTP)
	listen := func(addr string, port int, tlsCfg *tls.Config) error {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		s.addrs[port] = ln.Addr().String()
		srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10, TLSConfig: tlsCfg}
		s.httpSrv = append(s.httpSrv, srv)
		if tlsCfg != nil {
			go srv.ServeTLS(ln, "", "")
		} else {
			go srv.Serve(ln)
		}
		return nil
	}
	if httpAddr != "" {
		if err := listen(httpAddr, 80, nil); err != nil {
			return err
		}
	}
	if httpsAddr != "" {
		cert, err := selfSigned(s.domain)
		if err != nil {
			return err
		}
		if err := listen(httpsAddr, 443, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if dnsAddr != "" {
		pc, err := net.ListenPacket("udp", dnsAddr)
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err != nil {
			pc.Close()
			return err
		}
		s.addrs[53] = pc.LocalAddr().String()
		h := dns.HandlerFunc(s.handleDNS)
		udp, tcp := &dns.Server{PacketConn: pc, Handler: h}, &dns.Server{Listener: ln, Handler: h}
		s.dnsSrv = append(s.dnsSrv, udp, tcp)
		go udp.ActivateAndServe()
		go tcp.ActivateAndServe()
	}
	return nil
}

func (s *Server) Addr(port int) string { return s.addrs[port] }

func (s *Server) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, h := range s.httpSrv {
		h.Shutdown(ctx)
	}
	for _, d := range s.dnsSrv {
		d.Shutdown()
	}
}

func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.Callbacks = append([]Callback(nil), s.stats.Callbacks...)
	return st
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
	return os.Rename(tmp, path)
}

// match finds a registered correlation ID in a name under the collector's
// domain, the way interactsh does: the label holding it, and every label
// in front of it, form the full ID.
func (s *Server) match(name string) (id, unique, full string, ok bool) {
	name = scenario.Canon(name)
	if !strings.HasSuffix(name, "."+s.domain) {
		return "", "", "", false
	}
	labels := strings.Split(strings.TrimSuffix(name, "."+s.domain), ".")
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, l := range labels {
		if len(l) < idLength {
			continue
		}
		if _, known := s.sessions[l[:idLength]]; known {
			u := l
			if len(u) > idLength+nonceLength {
				u = u[:idLength+nonceLength]
			}
			return l[:idLength], u, strings.Join(labels[:i+1], "."), true
		}
	}
	return "", "", "", false
}

func (s *Server) record(id string, it Interaction) {
	plain, _ := json.Marshal(it)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.stats.Callbacks) < maxLogged {
		s.stats.Callbacks = append(s.stats.Callbacks, Callback{Protocol: it.Protocol, FullID: it.FullID, From: it.RemoteAddress, At: it.Timestamp})
	}
	sess := s.sessions[id]
	if sess == nil || len(sess.pending) >= maxPerSession {
		return
	}
	if enc, err := encrypt(sess.aesKey, plain); err == nil {
		sess.pending = append(sess.pending, enc)
	}
}

func remoteIP(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func (s *Server) handleDNS(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	if len(req.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		w.WriteMsg(m)
		return
	}
	q := req.Question[0]
	name := scenario.Canon(q.Name)
	if name != s.domain && !strings.HasSuffix(name, "."+s.domain) {
		m.Rcode = dns.RcodeRefused
		w.WriteMsg(m)
		return
	}
	if q.Qtype == dns.TypeA || q.Qtype == dns.TypeANY {
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1},
			A:   net.ParseIP(s.ip).To4(),
		})
	}
	w.WriteMsg(m)
	if id, unique, full, ok := s.match(name); ok {
		s.record(id, Interaction{Protocol: "dns", UniqueID: unique, FullID: full, QType: dns.TypeToString[q.Qtype],
			RawRequest: req.String(), RemoteAddress: remoteIP(w.RemoteAddr().String()), Timestamp: time.Now().UTC()})
	}
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if id, unique, full, ok := s.match(host); ok {
		raw, _ := httputil.DumpRequest(r, false)
		proto := "http"
		if r.TLS != nil {
			proto = "https"
		}
		s.record(id, Interaction{Protocol: proto, UniqueID: unique, FullID: full, RawRequest: string(raw),
			RemoteAddress: remoteIP(r.RemoteAddr), Timestamp: time.Now().UTC()})
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html><head></head><body>" + reverse(full) + "</body></html>"))
		return
	}
	switch r.URL.Path {
	case "/register":
		s.register(w, r)
	case "/poll":
		s.poll(w, r)
	case "/deregister":
		s.deregister(w, r)
	default:
		w.Write([]byte("<html><head></head><body></body></html>"))
	}
}

func reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func jsonReply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PublicKey     string `json:"public-key"`
		SecretKey     string `json:"secret-key"`
		CorrelationID string `json:"correlation-id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		jsonReply(w, http.StatusBadRequest, map[string]string{"error": "could not decode json body"})
		return
	}
	id := strings.ToLower(req.CorrelationID)
	if len(id) != idLength || req.SecretKey == "" || len(req.SecretKey) > 128 {
		jsonReply(w, http.StatusBadRequest, map[string]string{"error": "invalid correlation-id or secret-key"})
		return
	}
	pub, err := parsePublicKey(req.PublicKey)
	if err != nil {
		jsonReply(w, http.StatusBadRequest, map[string]string{"error": "could not read public key"})
		return
	}
	key := make([]byte, 32)
	rand.Read(key)
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, key, nil)
	if err != nil {
		jsonReply(w, http.StatusBadRequest, map[string]string{"error": "could not encrypt key"})
		return
	}
	s.mu.Lock()
	_, exists := s.sessions[id]
	full := len(s.sessions) >= maxSessions
	if !exists && !full {
		s.sessions[id] = &session{secret: req.SecretKey, aesKey: key, wrapped: base64.StdEncoding.EncodeToString(wrapped)}
		s.stats.Sessions++
	}
	s.mu.Unlock()
	switch {
	case exists:
		jsonReply(w, http.StatusBadRequest, map[string]string{"error": "correlation-id provided already exists"})
	case full:
		jsonReply(w, http.StatusServiceUnavailable, map[string]string{"error": "too many sessions"})
	default:
		jsonReply(w, http.StatusOK, map[string]string{"message": "registration successful"})
	}
}

func (s *Server) poll(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(r.URL.Query().Get("id"))
	secret := r.URL.Query().Get("secret")
	s.mu.Lock()
	sess := s.sessions[id]
	if sess == nil || !strings.EqualFold(sess.secret, secret) {
		s.mu.Unlock()
		jsonReply(w, http.StatusBadRequest, map[string]string{"error": "could not get interactions: correlation-id not found"})
		return
	}
	data := sess.pending
	sess.pending = nil
	s.stats.Polls++
	wrapped := sess.wrapped
	s.mu.Unlock()
	if data == nil {
		data = []string{}
	}
	jsonReply(w, http.StatusOK, map[string]any{"data": data, "extra": nil, "aes_key": wrapped})
}

func (s *Server) deregister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CorrelationID string `json:"correlation-id"`
		SecretKey     string `json:"secret-key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		jsonReply(w, http.StatusBadRequest, map[string]string{"error": "could not decode json body"})
		return
	}
	id := strings.ToLower(req.CorrelationID)
	s.mu.Lock()
	if sess := s.sessions[id]; sess != nil && strings.EqualFold(sess.secret, req.SecretKey) {
		delete(s.sessions, id)
	}
	s.mu.Unlock()
	jsonReply(w, http.StatusOK, map[string]string{"message": "deregistration successful"})
}

func parsePublicKey(b64 string) (*rsa.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() < 2048 || pub.N.BitLen() > 8192 {
		return nil, errors.New("need an RSA key of 2048 to 8192 bits")
	}
	return pub, nil
}

// encrypt is AES-256-CTR with the IV in front, base64 encoded, as
// interactsh clients expect.
func encrypt(key, msg []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	out := make([]byte, aes.BlockSize+len(msg))
	if _, err := rand.Read(out[:aes.BlockSize]); err != nil {
		return "", err
	}
	cipher.NewCTR(block, out[:aes.BlockSize]).XORKeyStream(out[aes.BlockSize:], msg)
	return base64.StdEncoding.EncodeToString(out), nil
}
