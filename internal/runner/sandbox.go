package runner

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Everything here exists because the tool under test is untrusted. It runs
// as nobody with no capabilities on a network the host has no address on,
// and nothing it writes is trusted when it comes back out.

// MaxOutput caps how much of a tool's output file, stdout or stderr is kept.
const MaxOutput = 64 << 20

// toolHardening is applied to every tool container.
var toolHardening = []string{
	"--user", "65534:65534",
	"--cap-drop", "ALL",
	"--security-opt", "no-new-privileges",
	"--read-only",
	"--tmpfs", "/tmp:rw,nosuid,nodev,size=256m",
	"-e", "HOME=/tmp",
	"--pids-limit", "512",
	"--cpus", "2",
	"--memory", "2g",
	"--memory-swap", "2g",
}

// rangeHardening is applied to the resolver, web host and self-test
// containers. They run our own binary but still get nothing they don't
// need: binding ports below 1024 is the only privilege left.
var rangeHardening = []string{
	"--cap-drop", "ALL",
	"--cap-add", "NET_BIND_SERVICE",
	"--security-opt", "no-new-privileges",
	"--read-only",
	"--pids-limit", "256",
	"--memory", "256m",
}

// networkOptions make the run's network internal and stop Docker giving
// the host an address on it, so containers can't reach host services
// through the bridge gateway.
var networkOptions = []string{
	"--internal",
	"-o", "com.docker.network.bridge.inhibit_ipv4=true",
}

// hostOnSubnet reports a host interface address inside subnet. If the
// host has one, containers on that network could reach host services.
func hostOnSubnet(subnet string) (string, error) {
	_, n, err := net.ParseCIDR(subnet)
	if err != nil {
		return "", err
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && n.Contains(ipn.IP) {
			return ipn.IP.String(), nil
		}
	}
	return "", nil
}

// openOutput opens a file the tool wrote, refusing anything that isn't a
// plain regular file inside dir. A tool controls /out, so a symlink there
// could otherwise point Touchstone at any file on the host.
func openOutput(dir, name string) (io.ReadCloser, error) {
	if name != filepath.Base(name) || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return nil, fmt.Errorf("output file %q must be a plain file name", name)
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(f, MaxOutput), f}, nil
}

// cappedFile writes up to MaxOutput bytes and quietly drops the rest, so a
// tool that floods stdout can't fill the disk.
type cappedFile struct {
	f       *os.File
	written int64
}

func createCapped(path string) (*cappedFile, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	return &cappedFile{f: f}, nil
}

func (c *cappedFile) Write(p []byte) (int, error) {
	n := len(p)
	if room := MaxOutput - c.written; room < int64(len(p)) {
		if room <= 0 {
			return n, nil
		}
		p = p[:room]
	}
	w, err := c.f.Write(p)
	c.written += int64(w)
	if err != nil {
		return w, err
	}
	return n, nil
}

func (c *cappedFile) Close() error { return c.f.Close() }

// shellQuote quotes a value for sh, for paths substituted into local-mode
// commands that may contain spaces or metacharacters.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-:") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
