package trace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogCapsAndRoundTrips(t *testing.T) {
	l := New("honest")
	for i := 0; i < Max+5; i++ {
		l.Add(Event{Kind: "http", Path: strings.Repeat("a", 500)})
	}
	p := filepath.Join(t.TempDir(), "x.trace.jsonl")
	if err := l.WriteFile(p); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(p)
	defer f.Close()
	ev := Read(f, Max+10)
	if len(ev) != Max+1 || ev[0].Server != "honest" || len(ev[0].Path) != 200 {
		t.Fatalf("%d events, first %+v", len(ev), ev[0].Server)
	}
	if last := ev[len(ev)-1]; last.Kind != "dropped" || last.Bytes != 5 {
		t.Fatalf("last %+v", last)
	}
	if PathFor("/range/honest.json") != "/range/honest.trace.jsonl" {
		t.Fatal(PathFor("/range/honest.json"))
	}
	var nilLog *Log
	nilLog.Add(Event{}) // must not panic
}

func FuzzRead(f *testing.F) {
	f.Add(`{"kind":"dns","name":"a"}` + "\n" + `{"kind":"dropped","bytes":3}`)
	f.Add("{\n}\n\x00\xff")
	f.Fuzz(func(t *testing.T, in string) {
		if ev := Read(strings.NewReader(in), 50); len(ev) > 50 {
			t.Fatal("limit ignored")
		}
	})
}
