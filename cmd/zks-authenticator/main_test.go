package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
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
