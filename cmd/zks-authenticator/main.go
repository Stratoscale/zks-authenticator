// Command zks-authenticator is kubectl's credential plugin for ZKS clusters: it signs in to
// zCompute with symp's credentials and prints the cluster token ZKS issues to that identity.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/Stratoscale/zks-authenticator/internal/authn"
	"github.com/Stratoscale/zks-authenticator/internal/cache"
	"github.com/Stratoscale/zks-authenticator/internal/credentials"
	"github.com/Stratoscale/zks-authenticator/internal/kubeconfig"
	"github.com/Stratoscale/zks-authenticator/internal/zcompute"
)

// minTokenValidity is how long a cached cluster token must still be valid to be handed out, so
// a token kubectl gets does not expire during its command.
const minTokenValidity = time.Minute

// version is set at build time with -ldflags "-X main.version=<version>".
var version = "dev"

const usage = `zks-authenticator: kubectl credentials for ZKS clusters

Usage:
  zks-authenticator token      --cluster-id <id> [options]   print an ExecCredential (kubectl runs this)
  zks-authenticator kubeconfig --cluster-id <id> [options]   print a kubeconfig that runs "token"
  zks-authenticator flush                                    drop every cached token
  zks-authenticator version                                  print the version

Credentials are symp's: flags, then SYMP_* env, then a profile of ~/.symp/credentials
(SYMP_CREDENTIALS_FILE), then the VM's instance profile when the URL comes from instance metadata.
Run "zks-authenticator <command> -h" for the options.
`

type options struct {
	creds     credentials.Credentials
	clusterID string
	insecure  bool
	caFile    string
}

func (o *options) register(fs *flag.FlagSet) {
	fs.StringVar(&o.clusterID, "cluster-id", "", "ZKS cluster ID (required)")
	fs.StringVar(&o.creds.Profile, "profile", "", "credentials-file profile (SYMP_PROFILE, default \"default\")")
	fs.StringVar(&o.creds.URL, "url", "", "zCompute URL (SYMP_URL)")
	fs.StringVar(&o.creds.Role, "role", "", "role ID to assume (SYMP_ASSUME_ROLE)")
	fs.StringVar(&o.creds.SessionName, "session-name", "", "assume-role session name (SYMP_SESSION_NAME, default <host>-<user>)")
	fs.BoolVar(&o.insecure, "insecure", false, "skip verifying the zCompute API certificate")
	fs.StringVar(&o.caFile, "cacert", "", "CA bundle that verifies the zCompute API certificate")
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "zks-authenticator:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout io.Writer, getenv func(string) string) error {
	err := dispatch(ctx, args, stdout, getenv)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

func dispatch(ctx context.Context, args []string, stdout io.Writer, getenv func(string) string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errors.New("no command")
	}
	switch args[0] {
	case "token":
		return runToken(ctx, args[1:], stdout, getenv)
	case "kubeconfig":
		return runKubeconfig(ctx, args[1:], stdout, getenv)
	case "flush":
		return runFlush(args[1:])
	case "version":
		return runVersion(args[1:], stdout)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runToken(ctx context.Context, args []string, stdout io.Writer, getenv func(string) string) error {
	var o options
	var noCache bool
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	o.register(fs)
	fs.BoolVar(&noCache, "no-cache", false, "neither read nor write the token cache")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := newSession(ctx, &o, getenv)
	if err != nil {
		return err
	}

	var tokens *cache.Cache
	if dir, err := cache.DefaultDir(); err == nil && !noCache {
		tokens = cache.New(dir)
	}
	ct, err := s.clusterToken(ctx, o.clusterID, tokens, os.Getppid())
	if err != nil {
		return err
	}
	return kubeconfig.WriteExecCredential(stdout, ct.Value, ct.ExpiresAt)
}

// clusterToken returns the token of clusterID for caller, the process that asks for it. A nil
// tokens turns the cache off.
func (s *session) clusterToken(ctx context.Context, clusterID string, tokens *cache.Cache, caller int) (*zcompute.Token, error) {
	key := cache.Key(append(s.identity(), clusterID)...)
	if tokens != nil {
		if e, ok := tokens.Get(key, minTokenValidity); ok && claim(tokens, *e, caller) {
			return &zcompute.Token{Value: e.Token, ExpiresAt: e.ExpiresAt}, nil
		}
	}
	ct, err := s.issueClusterToken(ctx, clusterID, tokens)
	if err != nil {
		return nil, err
	}
	if tokens != nil && !ct.ExpiresAt.IsZero() {
		e := cache.Entry{Token: ct.Value, ExpiresAt: ct.ExpiresAt}
		store(tokens, key, e)
		claim(tokens, e, caller)
	}
	return ct, nil
}

// issueClusterToken asks ZKS for a new token of clusterID, with the cached zCompute session if
// there is one that zCompute still accepts.
func (s *session) issueClusterToken(ctx context.Context, clusterID string, tokens *cache.Cache) (*zcompute.Token, error) {
	key := cache.Key(append([]string{"session"}, s.identity()...)...)
	if tokens != nil {
		if e, ok := tokens.Get(key, minTokenValidity); ok {
			ct, err := s.requestClusterToken(ctx, e.Token, clusterID)
			if !refused(err) {
				return ct, err
			}
		}
	}
	zt, err := s.login(ctx)
	if err != nil {
		return nil, err
	}
	if tokens != nil && !zt.ExpiresAt.IsZero() && !s.usesInstanceProfile() {
		store(tokens, key, cache.Entry{Token: zt.Value, ExpiresAt: zt.ExpiresAt})
	}
	return s.requestClusterToken(ctx, zt.Value, clusterID)
}

func (s *session) requestClusterToken(ctx context.Context, zcomputeToken, clusterID string) (*zcompute.Token, error) {
	ct, err := s.client.ClusterToken(ctx, zcomputeToken, clusterID)
	if err != nil {
		return nil, fmt.Errorf("get a token for cluster %s: %w", clusterID, err)
	}
	return ct, nil
}

func refused(err error) bool {
	var apiErr *zcompute.APIError
	return errors.As(err, &apiErr) &&
		(apiErr.Status == http.StatusUnauthorized || apiErr.Status == http.StatusForbidden)
}

// claim reports whether caller may get the cached token. client-go runs the plugin again in the
// same process only when the API server answered 401 to that token, so handing it back would
// fail the same way.
func claim(tokens *cache.Cache, e cache.Entry, caller int) bool {
	first, err := tokens.Claim(e, caller)
	if err != nil {
		warnCache(err)
		return true
	}
	return first
}

func store(tokens *cache.Cache, key string, e cache.Entry) {
	if err := tokens.Put(key, e); err != nil {
		warnCache(err)
	}
}

func warnCache(err error) {
	fmt.Fprintln(os.Stderr, "zks-authenticator: cache the token:", err)
}

func runFlush(args []string) error {
	if err := flag.NewFlagSet("flush", flag.ContinueOnError).Parse(args); err != nil {
		return err
	}
	dir, err := cache.DefaultDir()
	if err != nil {
		return err
	}
	return cache.New(dir).Clear()
}

func runVersion(args []string, stdout io.Writer) error {
	if err := flag.NewFlagSet("version", flag.ContinueOnError).Parse(args); err != nil {
		return err
	}
	_, err := fmt.Fprintln(stdout, version)
	return err
}

func runKubeconfig(ctx context.Context, args []string, stdout io.Writer, getenv func(string) string) error {
	var o options
	var server, tlsServerName, name, output string
	fs := flag.NewFlagSet("kubeconfig", flag.ContinueOnError)
	o.register(fs)
	fs.StringVar(&server, "server", "", "API server URL to write instead of the cluster's")
	fs.StringVar(&tlsServerName, "tls-server-name", "", "name to verify the API server certificate against, with --server")
	fs.StringVar(&name, "name", "", "cluster, user and context name (default zks-<cluster id>)")
	fs.StringVar(&output, "o", "", "file to write instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := newSession(ctx, &o, getenv)
	if err != nil {
		return err
	}
	zt, err := s.login(ctx)
	if err != nil {
		return err
	}
	raw, err := s.client.Kubeconfig(ctx, zt.Value, o.clusterID)
	if err != nil {
		return fmt.Errorf("get the kubeconfig of cluster %s: %w", o.clusterID, err)
	}
	cluster, err := kubeconfig.ClusterFrom(raw)
	if err != nil {
		return err
	}
	if server != "" {
		cluster.Server = server
	}
	cluster.TLSServerName = tlsServerName

	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	if name == "" {
		name = "zks-" + o.clusterID
	}
	out, err := kubeconfig.Build(name, cluster, kubeconfig.Exec{Command: self, Args: o.tokenArgs()})
	if err != nil {
		return err
	}
	if output == "" {
		_, err = stdout.Write(out)
		return err
	}
	return os.WriteFile(output, out, 0o600)
}

// tokenArgs are the token command's arguments that reproduce this identity. Values that come
// from env or the profile stay there, so kubectl follows a later change to them.
func (o *options) tokenArgs() []string {
	args := []string{"token", "--cluster-id", o.clusterID}
	add := func(flagName, value string) {
		if value != "" {
			args = append(args, "--"+flagName, value)
		}
	}
	add("profile", o.creds.Profile)
	add("url", o.creds.URL)
	add("role", o.creds.Role)
	add("session-name", o.creds.SessionName)
	add("cacert", o.caFile)
	if o.insecure {
		args = append(args, "--insecure")
	}
	return args
}

type session struct {
	creds  *credentials.Credentials
	client *zcompute.Client
	imds   authn.InstanceProfile
}

func newSession(ctx context.Context, o *options, getenv func(string) string) (*session, error) {
	if o.clusterID == "" {
		return nil, errors.New("--cluster-id is required")
	}
	creds, err := credentials.Resolve(o.creds, getenv)
	if err != nil {
		return nil, err
	}
	var imds authn.InstanceProfile
	if creds.URL == "" && !isTruthy(getenv("SYMP_DISABLE_IMDS")) {
		md := zcompute.NewMetadata()
		url, err := md.ClusterURL(ctx)
		if err != nil {
			return nil, fmt.Errorf("no zCompute URL: set --url, SYMP_URL or a profile url (%w)", err)
		}
		creds.URL, imds = url, md
	}
	if creds.URL == "" {
		return nil, errors.New("no zCompute URL: set --url, SYMP_URL or a profile url")
	}
	if creds.Role != "" && creds.SessionName == "" {
		creds.SessionName = authn.DefaultSessionName(creds.Username)
	}
	client, err := zcompute.New(creds.URL, zcompute.TLSOptions{
		Insecure: o.insecure || isTruthy(getenv("SYMP_INSECURE")),
		CAFile:   o.caFile,
	})
	if err != nil {
		return nil, err
	}
	return &session{creds: creds, client: client, imds: imds}, nil
}

// isTruthy reads a boolean environment value the way symp does.
func isTruthy(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func (s *session) login(ctx context.Context) (*zcompute.Token, error) {
	tok, _, err := authn.Login(ctx, s.creds, s.client, s.imds)
	return tok, err
}

func (s *session) usesInstanceProfile() bool {
	c := s.creds
	return s.imds != nil && c.Token == "" && c.Username == "" && c.Process == ""
}

// identity is whoever signs in, as whichever role: the parts of a cache key that tell one
// identity's tokens from another's.
func (s *session) identity() []string {
	c := s.creds
	who := c.Username
	switch {
	case c.Token != "":
		sum := sha256.Sum256([]byte(c.Token))
		who = "token:" + hex.EncodeToString(sum[:8])
	case c.Username == "" && c.Process != "":
		who = "process:" + c.Process
	case s.usesInstanceProfile():
		who = "metadata"
	}
	return []string{c.URL, c.Domain, c.Project, who, c.Role, c.SessionName}
}
