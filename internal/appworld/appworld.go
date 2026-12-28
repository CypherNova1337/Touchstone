// Package appworld runs the app behind template and command injection
// worlds: real Jinja2, Mako and Tornado templates and a real shell, in a
// container with no network that is reached only through a Unix socket.
package appworld

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/sqlworld"
)

// Image is the Python the app runs on, pinned by digest.
const Image = "python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"

//go:embed app.py
var appSource []byte

// The template engines, pinned by hash. Wheels with compiled parts fall
// back to pure Python where those don't fit the machine.
var wheels = []struct{ URL, SHA256 string }{
	{"https://files.pythonhosted.org/packages/62/a1/3d680cbfd5f4b8f15abc1d571870c5fc3e594bb582bc3b64ea099db13e56/jinja2-3.1.6-py3-none-any.whl", "85ece4451f492d0c13c5dd7c13a64681a86afae63a5f347908daf103ce6d2f67"},
	{"https://files.pythonhosted.org/packages/f3/f0/89e7aadfb3749d0f52234a0c8c7867877876e0a20b60e2188e9850794c17/MarkupSafe-3.0.2-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", "e17c96c14e19278594aa4841ec148115f9c7615a47382ecb6b82bd8fea3ab0c8"},
	{"https://files.pythonhosted.org/packages/87/fb/99f81ac72ae23375f22b7afdb7642aba97c00a713c217124420147681a2f/mako-1.3.10-py3-none-any.whl", "baef24a52fc4fc514a0887ac600f9f1cff3d82c61d4d700a1fa84d597b88db59"},
	{"https://files.pythonhosted.org/packages/f9/41/fb15f06e33d7430ca89420283a8762a4e6b8025b800ea51796ab5e6d9559/tornado-6.5.2-cp39-abi3-manylinux_2_5_x86_64.manylinux1_x86_64.manylinux_2_17_x86_64.manylinux2014_x86_64.whl", "e792706668c87709709c18b353da1f7662317b563ff69f00bab83595940c7108"},
}

// Pylib returns a directory holding the template engines, downloading and
// checking them the first time.
func Pylib() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no cache directory for the template engines: %w", err)
	}
	h := sha256.New()
	for _, w := range wheels {
		h.Write([]byte(w.SHA256))
	}
	dir := filepath.Join(base, "touchstone", "pylib-"+hex.EncodeToString(h.Sum(nil))[:12])
	if _, err := os.Stat(filepath.Join(dir, ".complete")); err == nil {
		return dir, nil
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".pylib-")
	if err != nil {
		if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
			return "", err
		}
		if tmp, err = os.MkdirTemp(filepath.Dir(dir), ".pylib-"); err != nil {
			return "", err
		}
	}
	defer os.RemoveAll(tmp)
	for _, w := range wheels {
		if err := fetchWheel(w.URL, w.SHA256, tmp); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, ".complete"), nil, 0o644); err != nil {
		return "", err
	}
	os.Chmod(tmp, 0o755)
	if err := os.Rename(tmp, dir); err != nil {
		if _, serr := os.Stat(filepath.Join(dir, ".complete")); serr == nil {
			return dir, nil
		}
		return "", err
	}
	return dir, nil
}

func fetchWheel(url, want, dest string) error {
	c := &http.Client{Timeout: 2 * time.Minute}
	resp, err := c.Get(url)
	if err != nil {
		return fmt.Errorf("downloading %s: %w", filepath.Base(url), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("downloading %s: %s", filepath.Base(url), resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != want {
		return fmt.Errorf("%s doesn't match its pinned hash", filepath.Base(url))
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	for _, f := range zr.File {
		name := filepath.FromSlash(f.Name)
		if !filepath.IsLocal(name) || !f.Mode().IsRegular() && !f.FileInfo().IsDir() {
			return fmt.Errorf("%s: unexpected entry %q", filepath.Base(url), f.Name)
		}
		if f.FileInfo().IsDir() {
			continue
		}
		path := filepath.Join(dest, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		r, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err == nil {
			_, err = io.Copy(out, io.LimitReader(r, 16<<20))
			out.Close()
		}
		r.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// files the command injection pages work on, and the flag that proves an
// injection ran.
var files = map[string]string{
	"files/readme.txt":        "Shared files for the operations team.\nAsk in #ops before deleting anything.\n",
	"files/report-2026.csv":   "month,orders,returns\njan,1204,31\nfeb,1188,27\nmar,1342,40\n",
	"files/invoice-1001.txt":  "Invoice 1001\nFernhill Supply\nTotal: 297.71\n",
	"files/products.txt":      "Atlas Jacket\nCanvas Boots\nCedar Lantern\nField Backpack\nHarbor Tent\nRidge Flask\n",
	"files/backups/notes.txt": "nightly backup at 02:00\n",
}

// Prepare writes the app, its config and its files into dir/app, and makes
// dir/sock for its socket.
func Prepare(dir string, s *scenario.Scenario, h scenario.WebHost) error {
	app := filepath.Join(dir, "app")
	for _, d := range []string{app, filepath.Join(app, "secret"), filepath.Join(dir, "sock")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	os.Chmod(filepath.Join(dir, "sock"), 0o777)
	type cfgPage struct {
		Path     string `json:"path"`
		Param    string `json:"param"`
		Kind     string `json:"kind"`
		Safe     bool   `json:"safe"`
		Show     string `json:"show"`
		Errors   string `json:"errors"`
		Engine   string `json:"engine,omitempty"`
		Template string `json:"template,omitempty"`
		Command  string `json:"command,omitempty"`
		Filter   string `json:"filter,omitempty"`
	}
	cfg := struct {
		Site  string    `json:"site"`
		Pages []cfgPage `json:"pages"`
	}{Site: siteName(s)}
	for _, e := range h.Endpoints {
		cfg.Pages = append(cfg.Pages, cfgPage{e.Path, e.Param, h.Role, e.Safe, e.Show, e.Errors, e.Engine, e.Template, e.Command, e.Filter})
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	out := map[string][]byte{"app.py": appSource, "config.json": data, "secret/flag": []byte(sqlworld.Flag(s.Seed) + "\n")}
	for name, body := range files {
		out[name] = []byte(body)
	}
	for name, body := range out {
		path := filepath.Join(app, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, body, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func siteName(s *scenario.Scenario) string {
	if s.World.Site.Name != "" {
		return s.World.Site.Name
	}
	return "Example"
}

// Args are the docker run flags and command for the app prepared in dir.
// It gets no network at all: its only way in or out is the socket.
func Args(dir, pylib string) []string {
	return []string{
		"--network", "none",
		"--user", "65534:65534",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--read-only",
		"--tmpfs", "/tmp:rw,size=16m,mode=1777",
		"--pids-limit", "128",
		"--memory", "256m",
		"--cpus", "1",
		"-v", filepath.Join(dir, "app") + ":/app:ro",
		"-v", filepath.Join(dir, "sock") + ":/sock",
		"-v", pylib + ":/pylib:ro",
		Image, "python3", "-I", "-B", "/app/app.py",
	}
}

// Socket is where the app prepared in dir listens.
func Socket(dir string) string { return filepath.Join(dir, "sock", "app.sock") }

// WaitReady waits until the app answers on its socket.
func WaitReady(socket string, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		c, err := net.DialTimeout("unix", socket, time.Second)
		if err == nil {
			c.SetDeadline(time.Now().Add(5 * time.Second))
			_, err = c.Write([]byte("HEAD / HTTP/1.0\r\n\r\n"))
			buf := make([]byte, 12)
			if err == nil {
				_, err = io.ReadFull(c, buf)
			}
			c.Close()
			if err == nil && strings.HasPrefix(string(buf), "HTTP/1.") {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the app at %s never came up: %v", socket, err)
		}
		time.Sleep(300 * time.Millisecond)
	}
}
