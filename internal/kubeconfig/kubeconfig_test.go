package kubeconfig

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

const zksKubeconfig = `apiVersion: v1
kind: Config
clusters:
- name: zks-x
  cluster:
    server: https://10.0.0.1:6443
    certificate-authority-data: Q0E=
users:
- name: zks-cluster-admin
  user:
    client-certificate-data: Y2VydA==
`

func TestExecCredential(t *testing.T) {
	var buf bytes.Buffer
	exp := time.Date(2026, 1, 1, 0, 15, 0, 0, time.UTC)
	if err := WriteExecCredential(&buf, "tok", exp); err != nil {
		t.Fatal(err)
	}
	var got struct {
		APIVersion, Kind string
		Status           struct{ Token, ExpirationTimestamp string }
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.APIVersion != execAPIVersion || got.Kind != "ExecCredential" ||
		got.Status.Token != "tok" || got.Status.ExpirationTimestamp != "2026-01-01T00:15:00Z" {
		t.Fatalf("got %+v", got)
	}
}

func TestBuildKeepsClusterAndDropsAdminCredential(t *testing.T) {
	cluster, err := ClusterFrom([]byte(zksKubeconfig))
	if err != nil {
		t.Fatal(err)
	}
	if cluster.Server != "https://10.0.0.1:6443" || string(cluster.CertificateAuthorityData) != "CA" {
		t.Fatalf("got %+v", cluster)
	}
	out, err := Build("zks-x", cluster, Exec{Command: "/bin/za", Args: []string{"token", "--cluster-id", "x"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"server: https://10.0.0.1:6443", "certificate-authority-data: Q0E=", "command: /bin/za", "interactiveMode: Never"} {
		if !bytes.Contains(out, []byte(want)) {
			t.Fatalf("kubeconfig lacks %q:\n%s", want, out)
		}
	}
	if bytes.Contains(out, []byte("client-certificate")) {
		t.Fatalf("kubeconfig carries the admin certificate:\n%s", out)
	}
}
