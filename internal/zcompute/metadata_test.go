package zcompute

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func serveMetadata(t *testing.T, answers map[string]string) *Metadata {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := answers[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return &Metadata{http: srv.Client(), credentialsURL: srv.URL + "/creds/", metadata: srv.URL + "/meta"}
}

func TestClusterURL(t *testing.T) {
	url, err := serveMetadata(t, map[string]string{"/meta": `{"cluster_url":"https://zc"}`}).ClusterURL(context.Background())
	if err != nil || url != "https://zc" {
		t.Fatalf("got %q, %v", url, err)
	}
	for name, answers := range map[string]map[string]string{
		"no cluster_url": {"/meta": `{}`},
		"not JSON":       {"/meta": `<html>`},
		"HTTP 404":       {},
	} {
		if _, err := serveMetadata(t, answers).ClusterURL(context.Background()); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestInstanceProfileTokenReadsFirstListedProfile(t *testing.T) {
	tok, err := serveMetadata(t, map[string]string{
		"/creds/":      "node\nother\n",
		"/creds/node":  `{"Token":"vm-token","Expiration":"2026-01-02T03:04:05Z"}`,
		"/creds/other": `{"Token":"wrong"}`,
	}).InstanceProfileToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := (Token{"vm-token", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}); *tok != want {
		t.Fatalf("got %+v, want %+v", *tok, want)
	}
}

func TestInstanceProfileTokenFailsWithoutProfileOrToken(t *testing.T) {
	for name, answers := range map[string]map[string]string{
		"no profile": {"/creds/": "\n"},
		"no token":   {"/creds/": "node", "/creds/node": `{}`},
	} {
		if _, err := serveMetadata(t, answers).InstanceProfileToken(context.Background()); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
