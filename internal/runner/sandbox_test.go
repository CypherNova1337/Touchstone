package runner

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/adapter"
)

func TestOpenOutputRefusesTricks(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("root:x:0:0\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "found.txt"), []byte("www.target.test\n"), 0o644)
	os.Symlink(secret, filepath.Join(dir, "link.txt"))
	os.Mkdir(filepath.Join(dir, "adir"), 0o755)

	f, err := openOutput(dir, "found.txt")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	for _, name := range []string{"link.txt", "adir", "../secret", "/etc/passwd", "..", "a/b"} {
		if f, err := openOutput(dir, name); err == nil {
			f.Close()
			t.Errorf("%q should have been refused", name)
		}
	}
}

func TestOpenOutputIsCapped(t *testing.T) {
	dir := t.TempDir()
	big, _ := os.Create(filepath.Join(dir, "big.txt"))
	big.Truncate(MaxOutput + 1<<20)
	big.Close()
	f, err := openOutput(dir, "big.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n, _ := io.Copy(io.Discard, f)
	if n != MaxOutput {
		t.Fatalf("read %d bytes, want the cap of %d", n, MaxOutput)
	}
}

func TestCappedFileDropsTheRest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stdout.txt")
	c, err := createCapped(path)
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 1<<20)
	for i := 0; i < MaxOutput/len(chunk)+5; i++ {
		if n, err := c.Write(chunk); err != nil || n != len(chunk) {
			t.Fatalf("write %d: n=%d err=%v (writers must never see an error)", i, n, err)
		}
	}
	c.Close()
	if st, _ := os.Stat(path); st.Size() != MaxOutput {
		t.Fatalf("file is %d bytes, want %d", st.Size(), MaxOutput)
	}
}

func TestShellQuote(t *testing.T) {
	cases := map[string]string{
		"/tmp/results/run-1/in":   "/tmp/results/run-1/in",
		"/tmp/my results/in":      "'/tmp/my results/in'",
		"/tmp/x;rm -rf ~":         "'/tmp/x;rm -rf ~'",
		"/tmp/it's":               `'/tmp/it'\''s'`,
		"/tmp/$(touch pwned)/out": "'/tmp/$(touch pwned)/out'",
	}
	for in, want := range cases {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestRescoreRefusesForeignPaths(t *testing.T) {
	for _, r := range []Result{
		{ScenarioPath: "/etc/passwd"},
		{ScenarioPath: "../../elsewhere/s.yaml"},
		{ScenarioPath: "scenarios/dns/01-baseline.yaml", Command: "x", Output: outputFile("../../../etc/shadow")},
	} {
		if err := Rescore(t.TempDir(), &r); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%+v: want a refusal, got %v", r, err)
		}
	}
}

func outputFile(name string) adapter.Output { return adapter.Output{File: name, Format: "lines"} }
