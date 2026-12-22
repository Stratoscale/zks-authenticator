// Package zcompute calls the zCompute APIs the authenticator needs: identity login and
// assume-role, instance metadata, and ZKS's cluster token and kubeconfig.
package zcompute

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	authTokenHeader    = "X-Auth-Token"
	subjectTokenHeader = "X-Subject-Token"
	requestTimeout     = 30 * time.Second
)

// Client talks to one zCompute cluster.
type Client struct {
	base string
	http *http.Client
}

// TLSOptions selects how the zCompute API's certificate is verified.
type TLSOptions struct {
	Insecure bool
	CAFile   string
}

// New returns a client for the zCompute cluster at baseURL.
func New(baseURL string, opts TLSOptions) (*Client, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.Insecure {
		cfg.InsecureSkipVerify = true //nolint:gosec // opted into with --insecure
	} else if opts.CAFile != "" {
		pem, err := os.ReadFile(opts.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificate in CA file %s", opts.CAFile)
		}
		cfg.RootCAs = pool
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = cfg
	return &Client{
		base: strings.TrimRight(baseURL, "/"),
		http: &http.Client{Transport: transport, Timeout: requestTimeout},
	}, nil
}

// APIError is a non-2xx answer, with the service's description when it gave one.
type APIError struct {
	Method, Path string
	Status       int
	Description  string
}

func (e *APIError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Description)
	}
	return fmt.Sprintf("%s %s: HTTP %d", e.Method, e.Path, e.Status)
}

// Token is a zCompute or cluster token and when it stops being valid; ExpiresAt is zero when
// the issuer did not say.
type Token struct {
	Value     string
	ExpiresAt time.Time
}

// PasswordLogin is symp's two-step login: a domain-scoped token for the user, exchanged for one
// scoped to the project.
func (c *Client) PasswordLogin(ctx context.Context, domain, project, username, password string) (*Token, error) {
	domainBody := map[string]any{"auth": map[string]any{
		"identity": map[string]any{
			"methods": []string{"password"},
			"password": map[string]any{"user": map[string]any{
				"name": username, "password": password, "domain": map[string]any{"name": domain},
			}},
		},
		"scope": map[string]any{"domain": map[string]any{"name": domain}},
	}}
	domainToken, err := c.auth(ctx, "", domainBody)
	if err != nil {
		return nil, err
	}
	return c.ScopeToProject(ctx, domainToken.Value, domain, project)
}

// ScopeToProject exchanges a token for one scoped to the project in domain.
func (c *Client) ScopeToProject(ctx context.Context, token, domain, project string) (*Token, error) {
	body := map[string]any{"auth": map[string]any{
		"identity": map[string]any{"methods": []string{"token"}, "token": map[string]any{"id": token}},
		"scope": map[string]any{"project": map[string]any{
			"name": project, "domain": map[string]any{"name": domain},
		}},
	}}
	return c.auth(ctx, token, body)
}

func (c *Client) auth(ctx context.Context, token string, body any) (*Token, error) {
	resp, err := c.do(ctx, http.MethodPost, "/api/v2/identity/auth", token, body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	value := resp.Header.Get(subjectTokenHeader)
	if value == "" {
		return nil, fmt.Errorf("login answered HTTP %d without a %s header", resp.StatusCode, subjectTokenHeader)
	}
	return &Token{Value: value, ExpiresAt: expiryFromBody(resp.Body)}, nil
}

// AssumeRole exchanges token for a token of roleID under sessionName.
func (c *Client) AssumeRole(ctx context.Context, token, roleID, sessionName string) (*Token, error) {
	resp, err := c.do(ctx, http.MethodPost, "/api/v2/identity/roles/"+roleID+"/assume-role", token,
		map[string]any{"session_name": sessionName})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	value := resp.Header.Get(subjectTokenHeader)
	if value == "" {
		var body struct {
			Token string `json:"token"`
			ID    string `json:"id"`
		}
		_ = json.Unmarshal(raw, &body)
		value = firstNonEmpty(body.Token, body.ID)
	}
	if value == "" {
		return nil, fmt.Errorf("assume-role answered HTTP %d without a token", resp.StatusCode)
	}
	return &Token{Value: value, ExpiresAt: expiryFromBody(bytes.NewReader(raw))}, nil
}

// ClusterToken is ZKS's token for clusterID, issued to whoever token belongs to.
func (c *Client) ClusterToken(ctx context.Context, token, clusterID string) (*Token, error) {
	var body struct {
		Token      string    `json:"token"`
		Expiration time.Time `json:"expiration_timestamp"`
	}
	if err := c.getJSON(ctx, "/api/v2/zks/clusters/"+clusterID+"/tokens/authentication", token, &body); err != nil {
		return nil, err
	}
	return &Token{Value: body.Token, ExpiresAt: body.Expiration}, nil
}

// Kubeconfig is ZKS's kubeconfig of clusterID, as YAML.
func (c *Client) Kubeconfig(ctx context.Context, token, clusterID string) ([]byte, error) {
	var body struct {
		Kubeconfig string `json:"kubeconfig"`
	}
	if err := c.getJSON(ctx, "/api/v2/zks/clusters/"+clusterID+"/kubeconfig", token, &body); err != nil {
		return nil, err
	}
	return []byte(body.Kubeconfig), nil
}

func (c *Client) getJSON(ctx context.Context, path, token string, out any) error {
	resp, err := c.do(ctx, http.MethodGet, path, token, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("GET %s: decode: %w", path, err)
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, path, token string, body any) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set(authTokenHeader, token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
		return nil, &APIError{Method: method, Path: path, Status: resp.StatusCode, Description: description(resp.Body)}
	}
	return resp, nil
}

func description(r io.Reader) string {
	raw, _ := io.ReadAll(io.LimitReader(r, 64<<10))
	var body struct {
		Description string `json:"description"`
		Message     string `json:"message"`
	}
	if json.Unmarshal(raw, &body) == nil {
		return firstNonEmpty(body.Description, body.Message)
	}
	return strings.TrimSpace(string(raw))
}

func expiryFromBody(r io.Reader) time.Time {
	var body struct {
		Token struct {
			ExpiresAt string `json:"expires_at"`
		} `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	if json.NewDecoder(r).Decode(&body) != nil {
		return time.Time{}
	}
	return parseTime(firstNonEmpty(body.Token.ExpiresAt, body.ExpiresAt))
}

func parseTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000000Z", "2006-01-02T15:04:05.000000"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
