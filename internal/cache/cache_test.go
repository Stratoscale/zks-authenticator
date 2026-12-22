package cache

import (
	"os"
	"testing"
	"time"
)

func TestGetHonoursMinValidity(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := New(t.TempDir())
	c.now = func() time.Time { return now }
	if err := c.Put("k", Entry{Token: "t", ExpiresAt: now.Add(90 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get("k", time.Minute); !ok {
		t.Fatal("a token valid 90s must be served with a 1m minimum")
	}
	if _, ok := c.Get("k", 2*time.Minute); ok {
		t.Fatal("a token valid 90s must not be served with a 2m minimum")
	}
}

func TestPutIsUserOnly(t *testing.T) {
	dir := t.TempDir() + "/c"
	c := New(dir)
	if err := c.Put("k", Entry{Token: "t", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{dir: 0o700, c.path("k"): 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Fatalf("%s mode %o, want %o", path, got, want)
		}
	}
}

func TestKeyDiffersPerPart(t *testing.T) {
	if Key("a", "b") == Key("ab") || Key("a", "b") == Key("a", "c") {
		t.Fatal("keys of different parts must differ")
	}
}

func TestClearRemovesEntries(t *testing.T) {
	c := New(t.TempDir() + "/c")
	if err := c.Put("k", Entry{Token: "t", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := c.Clear(); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get("k", 0); ok {
		t.Fatal("entry survived Clear")
	}
}
