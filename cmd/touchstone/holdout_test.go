package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHoldoutOffsets(t *testing.T) {
	k1, k2 := []byte("0123456789abcdef-one"), []byte("0123456789abcdef-two")
	a := holdoutOffset(k1, "dns/baseline")
	if a != holdoutOffset(k1, "dns/baseline") {
		t.Fatal("same key and world must give the same seed")
	}
	if a == holdoutOffset(k2, "dns/baseline") || a == holdoutOffset(k1, "dns/hard-mode") {
		t.Fatal("seeds must differ by key and by world")
	}
	if a < 1<<32 {
		t.Fatalf("offset %d overlaps -reseed's", a)
	}
}

func TestReadHoldoutKey(t *testing.T) {
	dir := t.TempDir()
	short := filepath.Join(dir, "short")
	os.WriteFile(short, []byte("tiny\n"), 0o600)
	if _, _, err := readHoldoutKey(short); err == nil {
		t.Fatal("a short key must be refused")
	}
	good := filepath.Join(dir, "good")
	os.WriteFile(good, []byte("a-long-enough-secret-key\n"), 0o600)
	key, id, err := readHoldoutKey(good)
	if err != nil || string(key) != "a-long-enough-secret-key" || len(id) != 12 {
		t.Fatalf("%q %q %v", key, id, err)
	}
}
