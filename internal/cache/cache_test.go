package cache

import (
	"os"
	"runtime"
	"sync"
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
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no Unix file modes: the ACL of %LocalAppData% keeps the cache private")
	}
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

func TestClaimIsGrantedOncePerTokenAndCaller(t *testing.T) {
	c := New(t.TempDir() + "/c")
	exp := time.Now().Add(time.Hour)
	one, two := Entry{Token: "one", ExpiresAt: exp}, Entry{Token: "two", ExpiresAt: exp}
	for i, step := range []struct {
		entry  Entry
		caller int
		want   bool
	}{{one, 1, true}, {one, 2, true}, {one, 1, false}, {one, 2, false}, {two, 1, true}, {two, 1, false}} {
		got, err := c.Claim(step.entry, step.caller)
		if err != nil {
			t.Fatal(err)
		}
		if got != step.want {
			t.Fatalf("step %d: caller %d claims %q: got %v, want %v", i+1, step.caller, step.entry.Token, got, step.want)
		}
	}
}

func TestSimultaneousClaimsAreAllRemembered(t *testing.T) {
	c := New(t.TempDir() + "/c")
	e := Entry{Token: "t", ExpiresAt: time.Now().Add(time.Hour)}
	const callers = 50
	var wg sync.WaitGroup
	for caller := range callers {
		wg.Go(func() {
			if first, err := c.Claim(e, caller); err != nil || !first {
				t.Errorf("caller %d: first claim got %v, %v", caller, first, err)
			}
		})
	}
	wg.Wait()
	for caller := range callers {
		if again, err := c.Claim(e, caller); err != nil || again {
			t.Errorf("caller %d: second claim got %v, %v: the first one was lost", caller, again, err)
		}
	}
}

func TestPutPrunesOnlyExpiredClaims(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := New(t.TempDir())
	c.now = func() time.Time { return now }
	old, live := Entry{Token: "old", ExpiresAt: now.Add(time.Minute)}, Entry{Token: "live", ExpiresAt: now.Add(time.Hour)}
	for _, e := range []Entry{old, live} {
		if _, err := c.Claim(e, 1); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(2 * time.Minute)
	if err := c.Put("k", live); err != nil {
		t.Fatal(err)
	}
	if first, _ := c.Claim(live, 1); first {
		t.Error("the claim of a valid token was pruned")
	}
	if first, _ := c.Claim(old, 1); !first {
		t.Error("the claim of an expired token was kept")
	}
}
