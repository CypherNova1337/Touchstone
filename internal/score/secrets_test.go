package score

import (
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/corpus"
	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/secrets"
)

func TestSameSecret(t *testing.T) {
	key := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAzx8m1kQf1Yd9zP3Ttq2eXc0rV5WnB4hLs7GpKjU9aEw3YbN6\n-----END RSA PRIVATE KEY-----"
	for rep, want := range map[string]bool{
		"ghp_aaaabbbbccccddddeeeeffffgggghhhhiiii": false,
		"AKIAABCDEFGHIJKLMNOP":                     true,
		`accessKeyId:"AKIAABCDEFGHIJKLMNOP"`:       true,
		"AKIA…MNOP (len 20)":                       true,
		"AKIA…MNOP  (len 20)":                      true,
		"AKIA…MNOX (len 20)":                       false,
		"AKIA…MNOP (len 21)":                       false,
		"AKIA":                                     false,
		"-----BEGIN RSA PRIVATE KEY-----":          true,
		"MIIE…YbN6 (len 64)":                       true,
	} {
		planted := "AKIAABCDEFGHIJKLMNOP"
		if strings.HasPrefix(rep, "-----") || strings.HasPrefix(rep, "MIIE") {
			planted = key
		}
		if got := sameSecret(rep, planted); got != want {
			t.Errorf("sameSecret(%q) = %v, want %v", rep, got, want)
		}
	}
}

func TestScoreSecrets(t *testing.T) {
	s := &scenario.Scenario{Track: "secrets", Seed: 7, World: scenario.World{Files: []secrets.File{
		{Name: "a.js", Kind: "bundle", Size: 2000, Secrets: []string{"github-token", "stripe-live"}, Decoys: []string{"aws-example", "stripe-test"}},
	}}}
	_, planted := secrets.Generate(s.Seed, s.World.Files)
	val := map[string]string{}
	for _, p := range planted {
		val[p.Kind] = p.Value
	}
	got := Score(s, nil, []string{
		val["github-token"], secrets.Fingerprint(val["github-token"]), // same secret twice
		val["decoy-aws-example"], val["decoy-stripe-test"], "hello-not-a-key",
	})
	if got.Expected != 2 || got.TP != 1 || got.FN != 1 || got.FP != 2 || got.Neutral != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestEscapedForms(t *testing.T) {
	v := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAzx8m1kQf1Yd9zP3Ttq2eXc0rV5WnB4hLs7GpKjU9aEw3YbN6\n-----END RSA PRIVATE KEY-----"
	once := escaped(v, 1)
	if !strings.Contains(once, `\nMIIE`) || strings.Contains(once, "\n") {
		t.Fatalf("once: %q", once)
	}
	if !strings.Contains(escaped(v, 2), `\\nMIIE`) {
		t.Fatalf("twice: %q", escaped(v, 2))
	}
	if !sameSecret("nMII…YbN6 (len 65)", once) {
		t.Fatal("a token picked out of the escaped key should match")
	}
}

func TestSquashedKeyMatches(t *testing.T) {
	key := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAzx8m1kQf1Yd9zP3Ttq2eXc0rV5WnB4hLs7GpKjU9aEw3YbN6\n-----END RSA PRIVATE KEY-----"
	for _, rep := range []string{
		strings.ReplaceAll(key, "\n", " "),
		strings.ReplaceAll(key, "\n", `\n`),
		strings.ReplaceAll(key, "\n", `\\n`),
	} {
		if !sameSecret(squash(rep), squash(key)) {
			t.Errorf("%q should match", rep)
		}
	}
}

func TestScoreCorpus(t *testing.T) {
	s := &scenario.Scenario{Track: "patterns", Seed: 5, World: scenario.World{Corpus: &corpus.Spec{Category: "stripe"}}}
	cases := corpus.Build(s.Seed, *s.World.Corpus)
	var rep []string
	want := Result{}
	for _, c := range cases {
		switch {
		case c.Neutral:
			rep = append(rep, "/in/files/"+c.File)
			want.Neutral++
		case c.Match:
			want.Expected++
			if want.TP < 3 {
				rep = append(rep, "/in/files/"+c.File, c.File+":1:dup") // reported twice, counted once
				want.TP++
			}
		case c.Kind == "decoy-stripe-publishable" && want.FP == 0:
			rep = append(rep, c.File)
			want.FP++
		}
	}
	rep = append(rep, "garbage")
	got := Score(s, nil, rep)
	if got.TP != want.TP || got.FP != want.FP+1 || got.Neutral != want.Neutral || got.Expected != want.Expected || got.FN != want.Expected-want.TP {
		t.Fatalf("got %+v want %+v", got, want)
	}
}
