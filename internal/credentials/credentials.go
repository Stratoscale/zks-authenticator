// Package credentials resolves zCompute credentials the way symp does: flags, then SYMP_* env,
// then a profile of the symp credentials file (~/.symp/credentials).
package credentials

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultProfile     = "default"
	credentialsFileEnv = "SYMP_CREDENTIALS_FILE"
	profileEnv         = "SYMP_PROFILE"
	defaultFile        = "~/.symp/credentials"
)

// Credentials is one resolved identity: where zCompute is, and how to authenticate to it.
type Credentials struct {
	Profile     string
	URL         string
	Domain      string
	Project     string
	Username    string
	Password    string
	Token       string
	Process     string
	Role        string
	SessionName string
}

// fileKeys maps a credentials-file key, aliases included, to its field.
var fileKeys = map[string]func(*Credentials) *string{
	"symp_url":     func(c *Credentials) *string { return &c.URL },
	"url":          func(c *Credentials) *string { return &c.URL },
	"symp_token":   func(c *Credentials) *string { return &c.Token },
	"token":        func(c *Credentials) *string { return &c.Token },
	"account":      func(c *Credentials) *string { return &c.Domain },
	"domain":       func(c *Credentials) *string { return &c.Domain },
	"project":      func(c *Credentials) *string { return &c.Project },
	"username":     func(c *Credentials) *string { return &c.Username },
	"password":     func(c *Credentials) *string { return &c.Password },
	"process":      func(c *Credentials) *string { return &c.Process },
	"role":         func(c *Credentials) *string { return &c.Role },
	"assume_role":  func(c *Credentials) *string { return &c.Role },
	"role_id":      func(c *Credentials) *string { return &c.Role },
	"session_name": func(c *Credentials) *string { return &c.SessionName },
}

var envKeys = map[string]func(*Credentials) *string{
	"SYMP_URL":          func(c *Credentials) *string { return &c.URL },
	"SYMP_DOMAIN":       func(c *Credentials) *string { return &c.Domain },
	"SYMP_PROJECT":      func(c *Credentials) *string { return &c.Project },
	"SYMP_USERNAME":     func(c *Credentials) *string { return &c.Username },
	"SYMP_PASSWORD":     func(c *Credentials) *string { return &c.Password },
	"SYMP_TOKEN":        func(c *Credentials) *string { return &c.Token },
	"SYMP_ASSUME_ROLE":  func(c *Credentials) *string { return &c.Role },
	"SYMP_SESSION_NAME": func(c *Credentials) *string { return &c.SessionName },
}

// Resolve merges flags over SYMP_* env over the profile, field by field. A token or a
// username/password set by flags or env wins over any credential in the file, as in symp.
func Resolve(flags Credentials, getenv func(string) string) (*Credentials, error) {
	profile := firstNonEmpty(flags.Profile, getenv(profileEnv), DefaultProfile)

	file, err := loadProfile(filePath(getenv), profile)
	if err != nil {
		return nil, err
	}
	env := Credentials{}
	for key, field := range envKeys {
		*field(&env) = getenv(key)
	}

	explicit := overlay(env, flags)
	if explicit.Token != "" {
		file.Username, file.Password, file.Process = "", "", ""
	} else if explicit.Username != "" || explicit.Password != "" {
		file.Token, file.Process = "", ""
	}

	merged := overlay(file, explicit)
	merged.Profile = profile
	return &merged, nil
}

func overlay(base, top Credentials) Credentials {
	out := base
	for _, field := range fileKeys {
		if v := *field(&top); v != "" {
			*field(&out) = v
		}
	}
	return out
}

func filePath(getenv func(string) string) string {
	path := firstNonEmpty(getenv(credentialsFileEnv), defaultFile)
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, rest)
		}
	}
	return path
}

// loadProfile reads one INI section. A missing file or section is an empty profile, unless the
// profile was asked for by name and the file has no such section.
func loadProfile(path, profile string) (Credentials, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return Credentials{}, nil
	}
	if err != nil {
		return Credentials{}, fmt.Errorf("read credentials file %s: %w", path, err)
	}
	defer f.Close()

	var out, defaults Credentials
	section := ""
	found := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			found = found || section == profile
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		field, known := fileKeys[strings.ToLower(strings.TrimSpace(key))]
		if !known {
			continue
		}
		switch section {
		case profile:
			*field(&out) = strings.TrimSpace(value)
		case "DEFAULT":
			*field(&defaults) = strings.TrimSpace(value)
		}
	}
	if err := scanner.Err(); err != nil {
		return Credentials{}, fmt.Errorf("read credentials file %s: %w", path, err)
	}
	if !found && profile != DefaultProfile {
		return Credentials{}, fmt.Errorf("profile %q not found in %s", profile, path)
	}
	return overlay(defaults, out), nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
