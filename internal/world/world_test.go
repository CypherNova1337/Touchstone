package world

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/CypherNova1337/touchstone/internal/scenario"
)

func oastWorld() *scenario.Scenario {
	return &scenario.Scenario{
		Track: "oast", Seed: 1,
		Input: scenario.Input{Domain: "shop.test"},
		World: scenario.World{
			Site: scenario.Site{Name: "Acme"},
			Zones: []scenario.Zone{
				{Name: "shop.test", Records: []scenario.Record{{Name: "www", Type: "A", Value: "10.77.0.20"}}},
				{Name: "oast.test", Forward: "@collector"},
			},
			Resolvers: []scenario.Resolver{{Name: "honest", IP: "10.77.0.2"}},
			Hosts: []scenario.WebHost{
				{Name: "collector", IP: "10.77.0.9", Role: "collector", Domain: "oast.test"},
				{Name: "app", IP: "10.77.0.20", Role: "ssrf", Inject: []string{"header:X-Forwarded-For"}, Callback: "http"},
				{Name: "mirror", IP: "10.77.0.21", Role: "reflect", Inject: []string{"header:X-Forwarded-For"}},
			},
		},
	}
}

// client is a minimal interactsh client: enough to prove the collector
// speaks the protocol real clients use.
type client struct {
	base   string
	id     string
	secret string
	key    *rsa.PrivateKey
}

func register(t *testing.T, base string) *client {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pub := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))
	c := &client{base: base, id: "ctesttesttesttest001", secret: "s3cret", key: key}
	body, _ := json.Marshal(map[string]string{"public-key": pub, "secret-key": c.secret, "correlation-id": c.id})
	resp, err := http.Post(base+"/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var r struct{ Message string }
	json.NewDecoder(resp.Body).Decode(&r)
	if resp.StatusCode != 200 || r.Message != "registration successful" {
		t.Fatalf("register: %d %q", resp.StatusCode, r.Message)
	}
	return c
}

func (c *client) poll(t *testing.T) []map[string]any {
	t.Helper()
	resp, err := http.Get(c.base + "/poll?id=" + c.id + "&secret=" + c.secret)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var r struct {
		Data   []string `json:"data"`
		AESKey string   `json:"aes_key"`
	}
	json.NewDecoder(resp.Body).Decode(&r)
	wrapped, _ := base64.StdEncoding.DecodeString(r.AESKey)
	key, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, c.key, wrapped, nil)
	if err != nil {
		t.Fatalf("aes key: %v", err)
	}
	var out []map[string]any
	for _, d := range r.Data {
		raw, _ := base64.StdEncoding.DecodeString(d)
		block, _ := aes.NewCipher(key)
		plain := make([]byte, len(raw)-aes.BlockSize)
		cipher.NewCTR(block, raw[:aes.BlockSize]).XORKeyStream(plain, raw[aes.BlockSize:])
		var it map[string]any
		if err := json.Unmarshal(plain, &it); err != nil {
			t.Fatalf("interaction: %v", err)
		}
		out = append(out, it)
	}
	return out
}

func TestCallbackLoop(t *testing.T) {
	s := oastWorld()
	r, err := Start(s, Ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	c := register(t, "http://"+r.Addr("collector", 80))

	payload := c.id + "abcdefghijklm.oast.test"
	for _, target := range []string{"app", "mirror"} {
		req, _ := http.NewRequest("GET", "http://"+r.Addr(target, 80)+"/", nil)
		req.Header.Set("X-Forwarded-For", "Mirror-"+target+"."+payload)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	var got []map[string]any
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && len(got) < 2; time.Sleep(100 * time.Millisecond) {
		got = append(got, c.poll(t)...)
	}
	protos := map[string]bool{}
	for _, it := range got {
		protos[it["protocol"].(string)] = true
		if full := it["full-id"].(string); full != "mirror-app."+c.id+"abcdefghijklm" {
			t.Errorf("full-id %q: should be the labels up to the correlation id, lowercased, without the domain", full)
		}
		if it["unique-id"] != c.id+"abcdefghijklm" {
			t.Errorf("unique-id %v", it["unique-id"])
		}
	}
	if !protos["dns"] || !protos["http"] {
		t.Fatalf("want a DNS and an HTTP callback from the ssrf target, got %v", got)
	}
	for _, cb := range r.Collectors["collector"].Stats().Callbacks {
		if strings.Contains(cb.FullID, "mirror-mirror") {
			t.Fatal("the reflect decoy must never call back")
		}
	}
	if again := c.poll(t); len(again) != 0 {
		t.Fatalf("polling must drain interactions, got %d more", len(again))
	}
}

func TestCollectorRejectsJunk(t *testing.T) {
	r, err := Start(oastWorld(), Ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	base := "http://" + r.Addr("collector", 80)
	for _, body := range []string{`not json`, `{"correlation-id":"short","secret-key":"x","public-key":"x"}`,
		`{"correlation-id":"ctesttesttesttest001","secret-key":"x","public-key":"bm90IGEga2V5"}`} {
		resp, err := http.Post(base+"/register", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Errorf("accepted %s", body)
		}
	}
	resp, _ := http.Get(base + "/poll?id=ctesttesttesttest001&secret=wrong")
	resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Error("poll with an unknown id must fail")
	}
}
