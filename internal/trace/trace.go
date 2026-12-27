// Package trace records what a tool did to a world: every DNS query and
// HTTP request, and what the world answered. It is what explain reads.
package trace

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Event is one exchange between the tool and a server in the world.
type Event struct {
	T      int64  `json:"t"`                // milliseconds since the server started
	Server string `json:"server"`           // resolver or host name in the scenario
	Kind   string `json:"kind"`             // dns or http
	From   string `json:"from,omitempty"`   // client address
	Name   string `json:"name"`             // query name, or the Host header
	Type   string `json:"type"`             // query type, or the method
	Net    string `json:"net,omitempty"`    // dns: udp or tcp
	Path   string `json:"path,omitempty"`   // http: path and query, cut to 200 bytes
	Code   string `json:"code"`             // rcode, or status
	Answer string `json:"answer,omitempty"` // dns: the answer values
	Note   string `json:"note,omitempty"`   // what the server did on purpose: hijacked, dropped, servfail, ...
	Bytes  int    `json:"bytes,omitempty"`  // http: response body size
}

// Max is how many events a server keeps; past it, only the count grows.
const Max = 100000

// Log collects events for one server. The zero value is not usable; use New.
type Log struct {
	mu      sync.Mutex
	server  string
	start   time.Time
	events  []Event
	dropped int
}

func New(server string) *Log { return &Log{server: server, start: time.Now()} }

// Add records e, stamping its time and server.
func (l *Log) Add(e Event) {
	if l == nil {
		return
	}
	e.Server = l.server
	if len(e.Path) > 200 {
		e.Path = e.Path[:200]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e.T = time.Since(l.start).Milliseconds()
	if len(l.events) >= Max {
		l.dropped++
		return
	}
	l.events = append(l.events, e)
}

// WriteFile writes the events as JSON lines, with a last line counting any
// that didn't fit.
func (l *Log) WriteFile(path string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	for _, e := range l.events {
		enc.Encode(e)
	}
	if l.dropped > 0 {
		enc.Encode(Event{Server: l.server, Kind: "dropped", Code: "over-limit", Bytes: l.dropped})
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// PathFor names a server's trace file after its stats file.
func PathFor(statsPath string) string {
	return strings.TrimSuffix(statsPath, ".json") + ".trace.jsonl"
}

// Read loads events, skipping lines that don't parse. limit caps how many
// are read, so a hostile file can't exhaust memory.
func Read(r io.Reader, limit int) []Event {
	var out []Event
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() && len(out) < limit {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Kind != "" {
			out = append(out, e)
		}
	}
	return out
}
