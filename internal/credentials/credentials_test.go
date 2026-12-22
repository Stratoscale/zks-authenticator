package credentials

import (
	"os"
	"path/filepath"
	"testing"
)

const file = `[DEFAULT]
domain = shared-domain

[lab]
url = https://lab
project = proj
username = alice
password = secret
role_id = r1

[tok]
symp_url = https://tok
token = filetoken
`

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func write(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "credentials")
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestResolveReadsProfileWithDefaultsAndAliases(t *testing.T) {
	c, err := Resolve(Credentials{Profile: "lab"}, env(map[string]string{credentialsFileEnv: write(t)}))
	if err != nil {
		t.Fatal(err)
	}
	want := Credentials{Profile: "lab", URL: "https://lab", Domain: "shared-domain", Project: "proj",
		Username: "alice", Password: "secret", Role: "r1"}
	if *c != want {
		t.Fatalf("got %+v, want %+v", *c, want)
	}
}

func TestResolveFlagsOverEnvOverFile(t *testing.T) {
	c, err := Resolve(Credentials{Profile: "lab", Role: "flag-role"}, env(map[string]string{
		credentialsFileEnv: write(t), "SYMP_ASSUME_ROLE": "env-role", "SYMP_PROJECT": "env-proj",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Role != "flag-role" || c.Project != "env-proj" {
		t.Fatalf("role %q project %q: want flag-role over env, env-proj over file", c.Role, c.Project)
	}
}

func TestResolveExplicitTokenDropsFileLogin(t *testing.T) {
	c, err := Resolve(Credentials{Profile: "lab"}, env(map[string]string{credentialsFileEnv: write(t), "SYMP_TOKEN": "t"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Token != "t" || c.Username != "" || c.Password != "" {
		t.Fatalf("got %+v: an env token must win over the file's username and password", *c)
	}
}

func TestResolveExplicitPasswordDropsFileToken(t *testing.T) {
	c, err := Resolve(Credentials{Profile: "tok"}, env(map[string]string{
		credentialsFileEnv: write(t), "SYMP_USERNAME": "bob", "SYMP_PASSWORD": "pw",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Token != "" || c.Username != "bob" {
		t.Fatalf("got %+v: an env username/password must win over the file's token", *c)
	}
}

func TestResolveUnknownNamedProfileFails(t *testing.T) {
	if _, err := Resolve(Credentials{Profile: "nope"}, env(map[string]string{credentialsFileEnv: write(t)})); err == nil {
		t.Fatal("want an error for a profile the file does not have")
	}
}

func TestResolveMissingFileIsEmptyDefaultProfile(t *testing.T) {
	c, err := Resolve(Credentials{}, env(map[string]string{credentialsFileEnv: filepath.Join(t.TempDir(), "none")}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile != DefaultProfile || c.URL != "" {
		t.Fatalf("got %+v", *c)
	}
}
