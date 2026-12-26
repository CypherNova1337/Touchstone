package main

import (
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/CypherNova1337/touchstone/internal/report"
)

func TestCarve(t *testing.T) {
	got, err := carve("10.201.0.0/16", 3)
	if err != nil || len(got) != 3 || got[2] != "10.201.2.0/24" {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := carve("10.201.0.0/23", 3); err == nil {
		t.Fatal("a /23 only holds two /24s")
	}
}

func TestGate(t *testing.T) {
	th, err := parseGate("precision=0.9,recall=0.5")
	if err != nil {
		t.Fatal(err)
	}
	card := report.Card{Tools: []report.ToolTotal{
		{Tool: "good", Precision: 1, Recall: 0.6},
		{Tool: "noisy", Precision: 0.4, Recall: 0.9},
		{Tool: "mute", Precision: math.NaN(), Recall: 0},
	}}
	err = checkGate(card, th)
	if !errors.Is(err, errGate) {
		t.Fatalf("want gate failure, got %v", err)
	}
	for _, want := range []string{"noisy: precision", "mute: precision", "mute: recall"} {
		if !contains(err.Error(), want) {
			t.Errorf("missing %q in:\n%v", want, err)
		}
	}
	if contains(err.Error(), "good:") {
		t.Error("good tool should pass")
	}
	if _, err := parseGate("speed=1"); err == nil {
		t.Fatal("unknown metric should be refused")
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
