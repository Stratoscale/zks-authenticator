package zcompute

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	imdsCredentialsURL = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
	imdsMetadataURL    = "http://169.254.169.254/openstack/latest/meta_data.json"
	imdsTimeout        = 2 * time.Second
)

// Metadata reads a zCompute VM's instance metadata.
type Metadata struct {
	http                     *http.Client
	credentialsURL, metadata string
}

// NewMetadata returns a reader of the instance metadata service.
func NewMetadata() *Metadata {
	return &Metadata{
		http:           &http.Client{Timeout: imdsTimeout},
		credentialsURL: imdsCredentialsURL,
		metadata:       imdsMetadataURL,
	}
}

// ClusterURL is the zCompute cluster URL the VM's metadata names.
func (m *Metadata) ClusterURL(ctx context.Context) (string, error) {
	var body struct {
		ClusterURL string `json:"cluster_url"`
	}
	if err := m.getJSON(ctx, m.metadata, &body); err != nil {
		return "", err
	}
	if body.ClusterURL == "" {
		return "", fmt.Errorf("instance metadata has no cluster_url")
	}
	return body.ClusterURL, nil
}

// InstanceProfileToken is the token of the VM's instance profile.
func (m *Metadata) InstanceProfileToken(ctx context.Context) (*Token, error) {
	raw, err := m.get(ctx, m.credentialsURL)
	if err != nil {
		return nil, err
	}
	name, _, _ := strings.Cut(strings.TrimSpace(string(raw)), "\n")
	if name == "" {
		return nil, fmt.Errorf("instance metadata lists no instance profile")
	}
	var body struct {
		Token      string `json:"Token"`
		Expiration string `json:"Expiration"`
	}
	if err := m.getJSON(ctx, m.credentialsURL+strings.TrimSpace(name), &body); err != nil {
		return nil, err
	}
	if body.Token == "" {
		return nil, fmt.Errorf("instance metadata credentials have no Token")
	}
	return &Token{Value: body.Token, ExpiresAt: parseTime(body.Expiration)}, nil
}

func (m *Metadata) getJSON(ctx context.Context, url string, out any) error {
	raw, err := m.get(ctx, url)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("instance metadata %s: %w", url, err)
	}
	return nil
}

func (m *Metadata) get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("instance metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("instance metadata %s: HTTP %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}
