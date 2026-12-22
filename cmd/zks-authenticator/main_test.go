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

func fakeZKS(t *testing.T) *httptest.Server {
	t.Helper()
	issued := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		issued++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":                fmt.Sprintf("token-%d", issued),
			"expiration_timestamp": time.Now().Add(15 * time.Minute),
		})
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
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
	srv := fakeZKS(t)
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
	srv := fakeZKS(t)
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
