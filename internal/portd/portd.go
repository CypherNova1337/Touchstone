// Package portd plays a host with services on chosen TCP ports, each
// answering the way the real software does, so port scanners and service
// detection have something true to find. Every other port is closed.
package portd

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/trace"
)

// maxConns bounds how many connections a port serves at once; a scanner
// holding more just waits.
const maxConns = 64

// Server is one host's ports.
type Server struct {
	host  scenario.WebHost
	ports []scenario.Port
	trace *trace.Log

	mu    sync.Mutex
	lns   []net.Listener
	addrs map[int]string
	stats Stats
	sem   chan struct{}
	done  chan struct{}
}

// Stats counts connections per port.
type Stats struct {
	Host        string         `json:"host"`
	Requests    int            `json:"requests"` // every connection, as web hosts count requests
	Connections map[string]int `json:"connections"`
}

func New(h scenario.WebHost) *Server {
	ports, _ := scenario.ParsePorts(h.Ports)
	return &Server{host: h, ports: ports, trace: trace.New(h.Name), addrs: map[int]string{},
		stats: Stats{Host: h.Name, Connections: map[string]int{}}, sem: make(chan struct{}, maxConns), done: make(chan struct{})}
}

// Start listens on every port; bind maps a scenario port to the address to
// listen on.
func (s *Server) Start(bind func(port int) string) error {
	cert, err := selfSigned(s.host.Hostname)
	if err != nil {
		return err
	}
	for _, p := range s.ports {
		ln, err := net.Listen("tcp", bind(p.Number))
		if err != nil {
			s.Stop()
			return fmt.Errorf("port %d: %w", p.Number, err)
		}
		if p.Service == "https" || p.Service == "imaps" {
			ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		}
		s.lns = append(s.lns, ln)
		s.addrs[p.Number] = ln.Addr().String()
		go s.accept(ln, p)
	}
	return nil
}

// Addr is where a scenario port really listens.
func (s *Server) Addr(port int) string { return s.addrs[port] }

func (s *Server) Stop() {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	for _, ln := range s.lns {
		ln.Close()
	}
}

func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// WriteTrace saves every connection the tool made.
func (s *Server) WriteTrace(path string) error { return s.trace.WriteFile(path) }

func (s *Server) accept(ln net.Listener, p scenario.Port) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case s.sem <- struct{}{}:
		case <-s.done:
			c.Close()
			return
		}
		go func() {
			defer func() { <-s.sem }()
			s.serve(c, p)
		}()
	}
}

func (s *Server) serve(c net.Conn, p scenario.Port) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	s.mu.Lock()
	s.stats.Connections[strconv.Itoa(p.Number)]++
	s.stats.Requests++
	s.mu.Unlock()
	n := 0
	cw := &counter{Conn: c, n: &n}
	r := bufio.NewReader(io.LimitReader(c, 64<<10))
	speak(cw, r, p.Service, s.host.Hostname)
	s.trace.Add(trace.Event{Kind: "tcp", From: c.RemoteAddr().String(), Name: strconv.Itoa(p.Number), Type: p.Service, Code: "open", Bytes: n})
}

type counter struct {
	net.Conn
	n *int
}

func (c *counter) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	*c.n += n
	return n, err
}

// speak plays a service: its banner, and answers to the first things a
// client or scanner sends.
func speak(w io.Writer, r *bufio.Reader, service, host string) {
	if host == "" {
		host = "server.local"
	}
	line := func() string {
		l, _ := r.ReadString('\n')
		return strings.TrimSpace(l)
	}
	switch service {
	case "ssh":
		fmt.Fprint(w, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n")
		line()
	case "ftp":
		fmt.Fprint(w, "220 (vsFTPd 3.0.5)\r\n")
		for i := 0; i < 8; i++ {
			cmd := strings.ToUpper(line())
			switch {
			case cmd == "":
				return
			case strings.HasPrefix(cmd, "USER"):
				fmt.Fprint(w, "331 Please specify the password.\r\n")
			case strings.HasPrefix(cmd, "PASS"):
				fmt.Fprint(w, "530 Login incorrect.\r\n")
			case strings.HasPrefix(cmd, "QUIT"):
				fmt.Fprint(w, "221 Goodbye.\r\n")
				return
			default:
				fmt.Fprint(w, "530 Please login with USER and PASS.\r\n")
			}
		}
	case "smtp":
		fmt.Fprintf(w, "220 %s ESMTP Postfix (Ubuntu)\r\n", host)
		for i := 0; i < 8; i++ {
			cmd := strings.ToUpper(line())
			switch {
			case cmd == "":
				return
			case strings.HasPrefix(cmd, "EHLO"):
				fmt.Fprintf(w, "250-%s\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-STARTTLS\r\n250 8BITMIME\r\n", host)
			case strings.HasPrefix(cmd, "HELO"):
				fmt.Fprintf(w, "250 %s\r\n", host)
			case strings.HasPrefix(cmd, "QUIT"):
				fmt.Fprint(w, "221 2.0.0 Bye\r\n")
				return
			default:
				fmt.Fprint(w, "502 5.5.2 Error: command not recognized\r\n")
			}
		}
	case "pop3":
		fmt.Fprint(w, "+OK Dovecot (Ubuntu) ready.\r\n")
		for i := 0; i < 8 && line() != ""; i++ {
			fmt.Fprint(w, "-ERR Unknown command.\r\n")
		}
	case "imap", "imaps":
		fmt.Fprint(w, "* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ STARTTLS AUTH=PLAIN] Dovecot (Ubuntu) ready.\r\n")
		for i := 0; i < 8; i++ {
			l := line()
			if l == "" {
				return
			}
			tag := strings.Fields(l)[0]
			fmt.Fprintf(w, "%s BAD Error in IMAP command received by server.\r\n", tag)
		}
	case "redis":
		for i := 0; i < 8; i++ {
			l := line()
			switch {
			case l == "":
				return
			case strings.HasPrefix(l, "*"), strings.HasPrefix(l, "$"):
				continue // the framing of a RESP array; the command is the next lines
			case strings.EqualFold(l, "PING"):
				fmt.Fprint(w, "+PONG\r\n")
			case strings.EqualFold(l, "INFO"):
				info := "# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\nos:Linux 6.1.0 x86_64\r\ntcp_port:6379\r\n"
				fmt.Fprintf(w, "$%d\r\n%s\r\n", len(info), info)
			default:
				fmt.Fprintf(w, "-ERR unknown command '%s', with args beginning with: \r\n", l)
			}
		}
	case "mysql":
		w.Write(mysqlGreeting())
	case "http", "https":
		req, err := readHTTP(r)
		body := "<!DOCTYPE html><html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>\n"
		status := "200 OK"
		if err != nil {
			status, body = "400 Bad Request", "<html><head><title>400 Bad Request</title></head><body><center><h1>400 Bad Request</h1></center></body></html>\n"
		} else if req != "/" {
			status, body = "404 Not Found", "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.24.0</center></body></html>\n"
		}
		fmt.Fprintf(w, "HTTP/1.1 %s\r\nServer: nginx/1.24.0 (Ubuntu)\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
	case "tcp":
		// Accepts and says nothing, like a service waiting for a client
		// protocol no scanner speaks.
		r.ReadString('\n')
	}
}

func readHTTP(r *bufio.Reader) (string, error) {
	first, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	parts := strings.Fields(first)
	if len(parts) < 3 || !strings.HasPrefix(parts[2], "HTTP/") {
		return "", fmt.Errorf("not http")
	}
	for i := 0; i < 100; i++ {
		l, err := r.ReadString('\n')
		if err != nil || strings.TrimSpace(l) == "" {
			break
		}
	}
	return parts[1], nil
}

// mysqlGreeting is a MySQL 8 protocol 10 handshake packet.
func mysqlGreeting() []byte {
	salt := make([]byte, 20)
	rand.Read(salt)
	for i := range salt {
		salt[i] = salt[i]%94 + 33
	}
	var p []byte
	p = append(p, 10)
	p = append(p, "8.0.36-0ubuntu0.22.04.1"...)
	p = append(p, 0)
	p = binary.LittleEndian.AppendUint32(p, 42)
	p = append(p, salt[:8]...)
	p = append(p, 0)
	p = binary.LittleEndian.AppendUint16(p, 0xffff)
	p = append(p, 0xff)
	p = binary.LittleEndian.AppendUint16(p, 2)
	p = binary.LittleEndian.AppendUint16(p, 0xdfff)
	p = append(p, 21)
	p = append(p, make([]byte, 10)...)
	p = append(p, salt[8:]...)
	p = append(p, 0)
	p = append(p, "caching_sha2_password"...)
	p = append(p, 0)
	hdr := []byte{byte(len(p)), byte(len(p) >> 8), byte(len(p) >> 16), 0}
	return append(hdr, p...)
}

func selfSigned(name string) (tls.Certificate, error) {
	if name == "" {
		name = "server.local"
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// WriteStats saves the connection counts, then the trace next to them.
func (s *Server) WriteStats(path string) error {
	b, err := json.MarshalIndent(s.Stats(), "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return s.trace.WriteFile(trace.PathFor(path))
}
