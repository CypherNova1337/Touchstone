package portd

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

func TestServices(t *testing.T) {
	h := scenario.WebHost{Name: "srv", Hostname: "srv.shop.test", Ports: []string{
		"1022 ssh", "1021 ftp", "1025 smtp", "1110 pop3", "1143 imap", "1080 http", "1443 https", "1306 mysql", "1379 redis", "1999 tcp"}}
	s := New(h)
	if err := s.Start(func(p int) string { return "127.0.0.1:0" }); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	talk := func(port int, send string, tlsOn bool) string {
		c, err := net.DialTimeout("tcp", s.Addr(port), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if tlsOn {
			tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
			if err := tc.Handshake(); err != nil {
				t.Fatalf("%d: %v", port, err)
			}
			c = tc
		}
		c.SetDeadline(time.Now().Add(time.Second))
		if send != "" {
			fmt.Fprint(c, send)
		}
		b, _ := io.ReadAll(bufio.NewReader(io.LimitReader(c, 4096)))
		return string(b)
	}
	for port, want := range map[int]string{1022: "SSH-2.0-OpenSSH", 1021: "220 (vsFTPd", 1025: "ESMTP Postfix", 1110: "+OK Dovecot", 1143: "IMAP4rev1"} {
		if got := talk(port, "QUIT\r\n", false); !strings.Contains(got, want) {
			t.Errorf("%d: %q", port, got)
		}
	}
	if got := talk(1379, "*1\r\n$4\r\nPING\r\n", false); !strings.Contains(got, "+PONG") {
		t.Errorf("redis RESP ping: %q", got)
	}
	if got := talk(1080, "GET / HTTP/1.0\r\n\r\n", false); !strings.HasPrefix(got, "HTTP/1.1 200 OK") || !strings.Contains(got, "nginx") {
		t.Errorf("http: %q", got)
	}
	if got := talk(1443, "GET /x HTTP/1.0\r\n\r\n", true); !strings.HasPrefix(got, "HTTP/1.1 404") {
		t.Errorf("https: %q", got)
	}
	if got := talk(1306, "", false); !strings.Contains(got, "8.0.36") || !strings.Contains(got, "caching_sha2_password") {
		t.Errorf("mysql: %q", got)
	}
	if got := talk(1999, "hello\n", false); got != "" {
		t.Errorf("silent port said %q", got)
	}
	if st := s.Stats(); st.Requests < 9 {
		t.Errorf("connections counted: %+v", st)
	}
}

func FuzzSpeak(f *testing.F) {
	f.Add("ssh", "SSH-2.0-x\r\n")
	f.Add("ftp", "USER a\r\nPASS b\r\nQUIT\r\n")
	f.Add("smtp", "EHLO x\r\nQUIT\r\n")
	f.Add("imap", "a1 LOGIN x y\r\n\r\n")
	f.Add("redis", "*1\r\n$4\r\nPING\r\nINFO\r\n")
	f.Add("http", "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	f.Add("http", "\x16\x03\x01\x00")
	f.Fuzz(func(t *testing.T, service, in string) {
		if !scenario.PortServices[service] {
			service = "http"
		}
		var out bytes.Buffer
		speak(&out, bufio.NewReader(strings.NewReader(in)), service, "x.test")
		if out.Len() > 64<<10 {
			t.Fatalf("%s answered %d bytes", service, out.Len())
		}
	})
}
