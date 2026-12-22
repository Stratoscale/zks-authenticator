package zcompute

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type request struct {
	method, path, token string
	body                map[string]any
}

type reply struct {
	status  int
	subject string
	body    string
}

func serve(t *testing.T, replies ...reply) (*Client, *[]request) {
	t.Helper()
	var got []request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := request{method: r.Method, path: r.URL.Path, token: r.Header.Get("X-Auth-Token")}
		_ = json.NewDecoder(r.Body).Decode(&req.body)
		if len(got) >= len(replies) {
			t.Errorf("unexpected request %+v", req)
			w.WriteHeader(http.StatusTeapot)
			return
		}
		rep := replies[len(got)]
		got = append(got, req)
		if rep.subject != "" {
			w.Header().Set("X-Subject-Token", rep.subject)
		}
		w.WriteHeader(rep.status)
		_, _ = io.WriteString(w, rep.body)
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL+"/", TLSOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return c, &got
}

func object(t *testing.T, raw string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPasswordLoginExchangesDomainTokenForProjectToken(t *testing.T) {
	c, got := serve(t,
		reply{status: 201, subject: "domain-token", body: `{}`},
		reply{status: 201, subject: "project-token", body: `{"token":{"expires_at":"2026-01-02T03:04:05.000000Z"}}`})
	tok, err := c.PasswordLogin(context.Background(), "d", "p", "u", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if want := (Token{"project-token", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}); *tok != want {
		t.Fatalf("got %+v, want %+v", *tok, want)
	}
	want := []request{
		{"POST", "/api/v2/identity/auth", "", object(t, `{"auth":{
			"identity":{"methods":["password"],"password":{"user":{"name":"u","password":"secret","domain":{"name":"d"}}}},
			"scope":{"domain":{"name":"d"}}}}`)},
		{"POST", "/api/v2/identity/auth", "domain-token", object(t, `{"auth":{
			"identity":{"methods":["token"],"token":{"id":"domain-token"}},
			"scope":{"project":{"name":"p","domain":{"name":"d"}}}}}`)},
	}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("got requests %+v, want %+v", *got, want)
	}
}

func TestPasswordLoginWithoutSubjectTokenFails(t *testing.T) {
	c, _ := serve(t, reply{status: 200, body: `{}`})
	if _, err := c.PasswordLogin(context.Background(), "d", "p", "u", "s"); err == nil {
		t.Fatal("want an error when the login answers without a token")
	}
}

func TestAssumeRoleReadsTokenFromHeaderOrBody(t *testing.T) {
	for name, rep := range map[string]reply{
		"header":     {status: 200, subject: "role-token", body: `{"expires_at":"2026-01-02T03:04:05Z"}`},
		"body token": {status: 200, body: `{"token":"role-token"}`},
		"body id":    {status: 200, body: `{"id":"role-token","expires_at":"2026-01-02T03:04:05Z"}`},
	} {
		t.Run(name, func(t *testing.T) {
			c, got := serve(t, rep)
			tok, err := c.AssumeRole(context.Background(), "base", "r1", "me")
			if err != nil {
				t.Fatal(err)
			}
			wantExpiry := strings.Contains(rep.body, "expires_at")
			if tok.Value != "role-token" || tok.ExpiresAt.IsZero() == wantExpiry {
				t.Fatalf("got %+v from %s", *tok, rep.body)
			}
			want := request{"POST", "/api/v2/identity/roles/r1/assume-role", "base", object(t, `{"session_name":"me"}`)}
			if !reflect.DeepEqual((*got)[0], want) {
				t.Fatalf("got request %+v, want %+v", (*got)[0], want)
			}
		})
	}
}

func TestAssumeRoleWithoutTokenFails(t *testing.T) {
	c, _ := serve(t, reply{status: 200, body: `{}`})
	if _, err := c.AssumeRole(context.Background(), "base", "r1", "me"); err == nil {
		t.Fatal("want an error when assume-role answers without a token")
	}
}

func TestClusterToken(t *testing.T) {
	c, got := serve(t, reply{status: 200, body: `{"token":"ct","expiration_timestamp":"2026-01-02T03:04:05Z"}`})
	tok, err := c.ClusterToken(context.Background(), "zt", "c1")
	if err != nil {
		t.Fatal(err)
	}
	if tok.Value != "ct" || !tok.ExpiresAt.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Fatalf("got %+v", *tok)
	}
	if want := (request{"GET", "/api/v2/zks/clusters/c1/tokens/authentication", "zt", nil}); !reflect.DeepEqual((*got)[0], want) {
		t.Fatalf("got request %+v, want %+v", (*got)[0], want)
	}
}

func TestKubeconfig(t *testing.T) {
	c, got := serve(t, reply{status: 200, body: `{"kubeconfig":"kind: Config\n"}`})
	raw, err := c.Kubeconfig(context.Background(), "zt", "c1")
	if err != nil || string(raw) != "kind: Config\n" {
		t.Fatalf("got %q, %v", raw, err)
	}
	if want := (request{"GET", "/api/v2/zks/clusters/c1/kubeconfig", "zt", nil}); !reflect.DeepEqual((*got)[0], want) {
		t.Fatalf("got request %+v, want %+v", (*got)[0], want)
	}
}

func TestErrorAnswerCarriesStatusAndDescription(t *testing.T) {
	for body, want := range map[string]string{
		`{"description":"no such cluster"}`: "no such cluster",
		`{"message":"denied"}`:              "denied",
		"upstream down\n":                   "upstream down",
	} {
		c, _ := serve(t, reply{status: 404, body: body})
		_, err := c.ClusterToken(context.Background(), "zt", "c1")
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != 404 || apiErr.Description != want {
			t.Errorf("body %q: got %v, want HTTP 404 with %q", body, err, want)
		}
	}
}

func TestCertificateIsVerifiedUnlessInsecure(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"kubeconfig":"x"}`)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		opts TLSOptions
		ok   bool
	}{
		"system roots": {TLSOptions{}, false},
		"CA file":      {TLSOptions{CAFile: ca}, true},
		"insecure":     {TLSOptions{Insecure: true}, true},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := New(srv.URL, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Kubeconfig(context.Background(), "zt", "c1"); (err == nil) != tc.ok {
				t.Fatalf("got %v, want success %v", err, tc.ok)
			}
		})
	}
}

func TestNewRejectsCAFileWithoutCertificate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New("https://zcompute", TLSOptions{CAFile: path}); err == nil {
		t.Fatal("want an error for a CA file without a certificate")
	}
}
