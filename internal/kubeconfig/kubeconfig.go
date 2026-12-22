// Package kubeconfig writes kubectl's side of the authenticator: the ExecCredential it prints,
// and a kubeconfig whose user runs it.
package kubeconfig

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"sigs.k8s.io/yaml"
)

const execAPIVersion = "client.authentication.k8s.io/v1beta1"

// WriteExecCredential prints token as kubectl's exec plugin output.
func WriteExecCredential(w io.Writer, token string, expiresAt time.Time) error {
	status := map[string]any{"token": token}
	if !expiresAt.IsZero() {
		status["expirationTimestamp"] = expiresAt.UTC().Format(time.RFC3339)
	}
	return json.NewEncoder(w).Encode(map[string]any{
		"apiVersion": execAPIVersion,
		"kind":       "ExecCredential",
		"status":     status,
	})
}

// Cluster is where a cluster's API server answers and what signs its certificate.
type Cluster struct {
	Server                   string `json:"server"`
	CertificateAuthorityData []byte `json:"certificate-authority-data"`
	TLSServerName            string `json:"tls-server-name,omitempty"`
}

// ClusterFrom reads the first cluster of a kubeconfig.
func ClusterFrom(raw []byte) (*Cluster, error) {
	var cfg struct {
		Clusters []struct {
			Cluster Cluster `json:"cluster"`
		} `json:"clusters"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse kubeconfig: %w", err)
	}
	if len(cfg.Clusters) == 0 || cfg.Clusters[0].Cluster.Server == "" {
		return nil, fmt.Errorf("kubeconfig has no cluster")
	}
	return &cfg.Clusters[0].Cluster, nil
}

// Exec is the command kubectl runs for the user's credential.
type Exec struct {
	Command string
	Args    []string
	Env     map[string]string
}

// Build is a kubeconfig of one cluster, user and context, all named name.
func Build(name string, cluster *Cluster, exec Exec) ([]byte, error) {
	var env []map[string]string
	for _, k := range slices.Sorted(maps.Keys(exec.Env)) {
		env = append(env, map[string]string{"name": k, "value": exec.Env[k]})
	}
	execCfg := map[string]any{
		"apiVersion":         execAPIVersion,
		"command":            exec.Command,
		"args":               exec.Args,
		"interactiveMode":    "Never",
		"provideClusterInfo": false,
	}
	if len(env) > 0 {
		execCfg["env"] = env
	}
	cfg := map[string]any{
		"apiVersion":      "v1",
		"kind":            "Config",
		"current-context": name,
		"clusters":        []any{map[string]any{"name": name, "cluster": cluster}},
		"users":           []any{map[string]any{"name": name, "user": map[string]any{"exec": execCfg}}},
		"contexts": []any{map[string]any{"name": name, "context": map[string]any{
			"cluster": name, "user": name,
		}}},
	}
	return yaml.Marshal(cfg)
}
