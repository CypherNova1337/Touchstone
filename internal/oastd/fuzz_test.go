package oastd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

// FuzzAPI throws arbitrary bodies and paths at the collector's register,
// poll and callback handlers.
func FuzzAPI(f *testing.F) {
	f.Add("/register", `{"public-key":"","secret-key":"s","correlation-id":"abcdefghijklmnopqrst"}`, "oast.test")
	f.Add("/register", `{"public-key":"LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0K","secret-key":"s","correlation-id":"x"}`, "oast.test")
	f.Add("/poll?id=abcdefghijklmnopqrst&secret=s", "", "oast.test")
	f.Add("/deregister", `{"correlation-id":"abcdefghijklmnopqrst","secret-key":"s"}`, "oast.test")
	f.Add("/", "", "abcdefghijklmnopqrstnonce12345678.oast.test")
	f.Add("/x", "\x00\xff", "..oast.test")
	s := New(&scenario.Scenario{}, scenario.WebHost{Name: "collector", IP: "10.77.0.9", Domain: "oast.test"})
	f.Fuzz(func(t *testing.T, path, body, host string) {
		if len(path) == 0 || path[0] != '/' {
			path = "/" + path
		}
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			req, err := http.NewRequest(method, "http://x"+path, strings.NewReader(body))
			if err != nil {
				return
			}
			req.Host = host
			req.RemoteAddr = "10.77.0.50:4000"
			s.handleHTTP(httptest.NewRecorder(), req)
		}
	})
}
