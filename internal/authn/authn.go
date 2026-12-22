// Package authn turns resolved credentials into a zCompute token, following symp's provider
// chain: a token, then a password login, then a process helper, then the VM's instance
// profile; then an assume-role when a role is set.
package authn

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/Stratoscale/zks-authenticator/internal/credentials"
	"github.com/Stratoscale/zks-authenticator/internal/zcompute"
)

const processTimeout = 30 * time.Second

// ErrNoCredentials means the chain found nothing to authenticate with.
var ErrNoCredentials = errors.New("no zCompute credentials: set a profile in ~/.symp/credentials, " +
	"SYMP_TOKEN, or SYMP_USERNAME/SYMP_PASSWORD with SYMP_DOMAIN and SYMP_PROJECT")

// sessionNameDisallowed is what AWS STS refuses in a RoleSessionName, and so does ZKS.
var sessionNameDisallowed = regexp.MustCompile(`[^\w+=,.@-]`)

// Identity is a client for the chain's remote calls.
type Identity interface {
	PasswordLogin(ctx context.Context, domain, project, username, password string) (*zcompute.Token, error)
	AssumeRole(ctx context.Context, token, roleID, sessionName string) (*zcompute.Token, error)
}

// InstanceProfile reads the VM's instance-profile token.
type InstanceProfile interface {
	InstanceProfileToken(ctx context.Context) (*zcompute.Token, error)
}

// Source names where the base token came from, for the cache key and for errors.
type Source string

const (
	SourceToken    Source = "token"
	SourceLogin    Source = "login"
	SourceProcess  Source = "process"
	SourceMetadata Source = "metadata"
)

// Login returns the zCompute token creds lead to, and the source of its base token.
func Login(ctx context.Context, creds *credentials.Credentials, id Identity, imds InstanceProfile) (*zcompute.Token, Source, error) {
	base, source, err := baseToken(ctx, creds, id, imds)
	if err != nil {
		return nil, source, err
	}
	if creds.Role == "" {
		return base, source, nil
	}
	session := creds.SessionName
	if session == "" {
		session = DefaultSessionName(creds.Username)
	}
	tok, err := id.AssumeRole(ctx, base.Value, creds.Role, session)
	if err != nil {
		return nil, source, fmt.Errorf("assume role %s: %w", creds.Role, err)
	}
	return tok, source, nil
}

func baseToken(ctx context.Context, c *credentials.Credentials, id Identity, imds InstanceProfile) (*zcompute.Token, Source, error) {
	switch {
	case c.Token != "":
		return &zcompute.Token{Value: c.Token}, SourceToken, nil
	case c.Username != "" || c.Password != "":
		if c.Username == "" || c.Password == "" || c.Domain == "" || c.Project == "" {
			return nil, SourceLogin, errors.New("a password login needs username, password, domain and project")
		}
		tok, err := id.PasswordLogin(ctx, c.Domain, c.Project, c.Username, c.Password)
		if err != nil {
			return nil, SourceLogin, fmt.Errorf("login as %s in %s/%s: %w", c.Username, c.Domain, c.Project, err)
		}
		return tok, SourceLogin, nil
	case c.Process != "":
		tok, err := runProcess(ctx, c)
		return tok, SourceProcess, err
	case imds != nil:
		tok, err := imds.InstanceProfileToken(ctx)
		if err != nil {
			return nil, SourceMetadata, fmt.Errorf("%w (%w)", ErrNoCredentials, err)
		}
		return tok, SourceMetadata, nil
	default:
		return nil, "", ErrNoCredentials
	}
}

// runProcess runs the profile's process helper, as symp does: its token on stdout, the profile's
// other values in SYMP_CRED_<KEY>.
func runProcess(ctx context.Context, c *credentials.Credentials) (*zcompute.Token, error) {
	ctx, cancel := context.WithTimeout(ctx, processTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Process)
	cmd.Env = os.Environ()
	for key, value := range map[string]string{
		"URL": c.URL, "DOMAIN": c.Domain, "PROJECT": c.Project, "USERNAME": c.Username,
		"ROLE": c.Role, "SESSION_NAME": c.SessionName,
	} {
		if value != "" {
			cmd.Env = append(cmd.Env, "SYMP_CRED_"+key+"="+value)
		}
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("credential process %s: %w: %s", c.Process, err, strings.TrimSpace(stderr.String()))
	}
	token := strings.TrimSpace(string(out))
	if token == "" {
		return nil, fmt.Errorf("credential process %s printed no token", c.Process)
	}
	return &zcompute.Token{Value: token}, nil
}

// DefaultSessionName is symp's default assume-role session name, <host>-<user>, cut to what ZKS
// accepts: 2 to 64 of [A-Za-z0-9_+=,.@-].
func DefaultSessionName(username string) string {
	host, _ := os.Hostname()
	user := username
	if user == "" {
		user = firstNonEmpty(os.Getenv("USER"), os.Getenv("USERNAME"), "symp")
	}
	name := sessionNameDisallowed.ReplaceAllString(host+"-"+user, "_")
	if len(name) > 64 {
		name = name[len(name)-64:]
	}
	return name
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
