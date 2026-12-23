package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Stratoscale/zks-authenticator/internal/cache"
	"github.com/Stratoscale/zks-authenticator/internal/zcompute"
)

func TestVersionPrintsBuildVersion(t *testing.T) {
	old := version
	t.Cleanup(func() { version = old })
	version = "v1.2.3"

	var out bytes.Buffer
	if err := run(context.Background(), []string{"version"}, &out, func(string) string { return "" }); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "v1.2.3\n" {
		t.Fatalf("got %q, want %q", got, "v1.2.3\n")
	}
}

type fakeZCompute struct {
	*httptest.Server
	logins, issued int
	revoked        map[string]bool
}

func startFakeZCompute(t *testing.T) *fakeZCompute {
	t.Helper()
	f := &fakeZCompute{revoked: map[string]bool{}}
	expiry := func() time.Time { return time.Now().Add(15 * time.Minute) }
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v2/identity/auth", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Auth-Token") == "" {
			f.logins++
		}
		w.Header().Set("X-Subject-Token", fmt.Sprintf("session-%d", f.logins))
		_ = json.NewEncoder(w).Encode(map[string]any{"token": map[string]any{"expires_at": expiry()}})
	})
	mux.HandleFunc("GET /api/v2/zks/clusters/{id}/tokens/authentication", func(w http.ResponseWriter, r *http.Request) {
		if f.revoked[r.Header.Get("X-Auth-Token")] {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.issued++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":                fmt.Sprintf("token-%d", f.issued),
			"expiration_timestamp": expiry(),
		})
	})
	f.Server = httptest.NewUnstartedServer(mux)
	f.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.StartTLS()
	t.Cleanup(f.Close)
	return f
}

func envWith(t *testing.T, values map[string]string) func(string) string {
	t.Helper()
	env := map[string]string{
		"SYMP_CREDENTIALS_FILE": filepath.Join(t.TempDir(), "none"),
		"SYMP_TOKEN":            "zcompute-token",
	}
	for k, v := range values {
		env[k] = v
	}
	return func(k string) string { return env[k] }
}

func TestSympInsecureSkipsVerificationOnlyWhenTruthy(t *testing.T) {
	srv := startFakeZCompute(t)
	for value, skips := range map[string]bool{
		"1": true, "true": true, "YES": true, " on ": true,
		"": false, "0": false, "false": false, "no": false, "off": false,
	} {
		t.Run(fmt.Sprintf("%q", value), func(t *testing.T) {
			env := envWith(t, map[string]string{"SYMP_URL": srv.URL, "SYMP_INSECURE": value})
			err := run(context.Background(), []string{"token", "--no-cache", "--cluster-id", "c"}, io.Discard, env)
			if skipped := err == nil; skipped != skips {
				t.Fatalf("certificate verification skipped: %v, want %v (err: %v)", skipped, skips, err)
			}
		})
	}
}

func TestRejectedTokenIsNotServedAgainToAnyOfItsCallers(t *testing.T) {
	srv := startFakeZCompute(t)
	s, err := newSession(context.Background(), &options{clusterID: "c", insecure: true},
		envWith(t, map[string]string{"SYMP_URL": srv.URL}))
	if err != nil {
		t.Fatal(err)
	}
	tokens := cache.New(t.TempDir())
	const kubectlA, kubectlB = 101, 102
	for i, step := range []struct {
		caller int
		want   string
		why    string
	}{
		{kubectlA, "token-1", "the cache is empty"},
		{kubectlB, "token-1", "another process shares the cached token"},
		{kubectlA, "token-2", "A asks again, so token-1 was rejected"},
		{kubectlB, "token-2", "B never got token-2"},
		{kubectlB, "token-3", "B asks again, so token-2 was rejected"},
	} {
		got, err := s.clusterToken(context.Background(), "c", tokens, step.caller)
		if err != nil {
			t.Fatal(err)
		}
		if got.Value != step.want {
			t.Fatalf("step %d, caller %d: got %s, want %s: %s", i+1, step.caller, got.Value, step.want, step.why)
		}
	}
}

func TestSympDisableIMDSSkipsMetadataOnlyWhenTruthy(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for value, disables := range map[string]bool{
		"1": true, "true": true, "YES": true, " on ": true,
		"": false, "0": false, "false": false, "no": false, "off": false,
	} {
		t.Run(fmt.Sprintf("%q", value), func(t *testing.T) {
			_, err := newSession(canceled, &options{clusterID: "c"}, envWith(t, map[string]string{"SYMP_DISABLE_IMDS": value}))
			if err == nil {
				t.Fatal("want an error without a zCompute URL")
			}
			if disabled := !errors.Is(err, context.Canceled); disabled != disables {
				t.Fatalf("metadata request skipped: %v, want %v (err: %v)", disabled, disables, err)
			}
		})
	}
}

func TestHelpOfEveryCommandSucceedsAndDoesNotRunIt(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("LocalAppData", filepath.Join(home, "cache"))
	dir, err := cache.DefaultDir()
	if err != nil {
		t.Fatal(err)
	}
	tokens := cache.New(dir)
	if err := tokens.Put("k", cache.Entry{Token: "t", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"token", "kubeconfig", "flush", "version"} {
		var out bytes.Buffer
		if err := run(context.Background(), []string{command, "-h"}, &out, envWith(t, nil)); err != nil {
			t.Errorf("%s -h: %v", command, err)
		}
		if out.Len() != 0 {
			t.Errorf("%s -h ran the command: %q", command, out.String())
		}
	}
	if _, ok := tokens.Get("k", 0); !ok {
		t.Error("flush -h emptied the cache")
	}
}

func passwordSession(t *testing.T, srv *fakeZCompute) *session {
	t.Helper()
	s, err := newSession(context.Background(), &options{clusterID: "c", insecure: true}, envWith(t, map[string]string{
		"SYMP_URL": srv.URL, "SYMP_TOKEN": "", "SYMP_USERNAME": "u", "SYMP_PASSWORD": "p",
		"SYMP_DOMAIN": "d", "SYMP_PROJECT": "pr",
	}))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustClusterToken(t *testing.T, s *session, clusterID string, tokens *cache.Cache) string {
	t.Helper()
	tok, err := s.clusterToken(context.Background(), clusterID, tokens, 101)
	if err != nil {
		t.Fatal(err)
	}
	return tok.Value
}

func TestZComputeSessionIsReusedAcrossClusterTokens(t *testing.T) {
	srv := startFakeZCompute(t)
	s, tokens := passwordSession(t, srv), cache.New(t.TempDir())
	first, second := mustClusterToken(t, s, "c1", tokens), mustClusterToken(t, s, "c2", tokens)
	if first == second || srv.logins != 1 {
		t.Fatalf("tokens %s and %s after %d logins, want two tokens from one login", first, second, srv.logins)
	}
}

func TestRevokedZComputeSessionIsReplacedByANewLogin(t *testing.T) {
	srv := startFakeZCompute(t)
	s, tokens := passwordSession(t, srv), cache.New(t.TempDir())
	mustClusterToken(t, s, "c1", tokens)
	srv.revoked["session-1"] = true
	mustClusterToken(t, s, "c2", tokens)
	mustClusterToken(t, s, "c3", tokens)
	if srv.logins != 2 {
		t.Fatalf("%d logins, want 2: one at the start and one after the revocation", srv.logins)
	}
}

func TestZComputeSessionIsNotReusedWithoutCache(t *testing.T) {
	srv := startFakeZCompute(t)
	s := passwordSession(t, srv)
	mustClusterToken(t, s, "c1", nil)
	mustClusterToken(t, s, "c2", nil)
	if srv.logins != 2 {
		t.Fatalf("%d logins, want 2 with the cache off", srv.logins)
	}
}

type fakeInstanceProfile struct{ reads int }

func (f *fakeInstanceProfile) InstanceProfileToken(context.Context) (*zcompute.Token, error) {
	f.reads++
	return &zcompute.Token{Value: "vm", ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func TestInstanceProfileIsReadForEveryClusterToken(t *testing.T) {
	srv := startFakeZCompute(t)
	s, tokens, profile := passwordSession(t, srv), cache.New(t.TempDir()), &fakeInstanceProfile{}
	s.creds.Username, s.creds.Password, s.imds = "", "", profile
	mustClusterToken(t, s, "c1", tokens)
	mustClusterToken(t, s, "c2", tokens)
	if profile.reads != 2 {
		t.Fatalf("instance profile read %d times, want 2: a VM's profile can change", profile.reads)
	}
}
