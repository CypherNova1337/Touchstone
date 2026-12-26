package secrets

import (
	"crypto/x509"
	"encoding/pem"
	"math/rand"
	"strings"
	"testing"
)

func TestPrivateKeyIsRealAndSeeded(t *testing.T) {
	a, b := privateKey(rand.New(rand.NewSource(1))), privateKey(rand.New(rand.NewSource(1)))
	if a != b {
		t.Fatal("same seed must give the same key")
	}
	block, _ := pem.Decode([]byte(a))
	if block == nil {
		t.Fatal("not PEM")
	}
	if _, err := x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
		t.Fatal(err)
	}
}

func TestFormats(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	for kind, prefix := range map[string]string{
		"aws-access-key": "AKIA", "github-token": "ghp_", "github-fine-grained": "github_pat_",
		"gitlab-token": "glpat-", "slack-bot-token": "xoxb-", "stripe-live": "sk_live_",
		"google-api-key": "AIza", "sendgrid": "SG.", "npm-token": "npm_", "jwt": "eyJ",
	} {
		if v := SecretKinds[kind](r); !strings.HasPrefix(v, prefix) {
			t.Errorf("%s: %q", kind, v)
		}
	}
	if v := SecretKinds["aws-access-key"](r); len(v) != 20 {
		t.Errorf("aws key length %d", len(v))
	}
	if v := SecretKinds["google-api-key"](r); len(v) != 39 {
		t.Errorf("google key length %d", len(v))
	}
}

func TestBundleIsOneLine(t *testing.T) {
	files, planted := Generate(9, []File{{Name: "a.js", Kind: "bundle", Size: 50000, Lines: 1, Secrets: []string{"stripe-live"}, Decoys: []string{"sha256"}}})
	body := string(files["a.js"])
	if n := strings.Count(strings.TrimSpace(body), "\n"); n != 2 { // banner, code, source map comment
		t.Fatalf("%d lines", n+1)
	}
	if len(planted) != 2 || !strings.Contains(body, planted[0].Value) || !strings.Contains(body, planted[1].Value) {
		t.Fatal("planted values missing")
	}
}
