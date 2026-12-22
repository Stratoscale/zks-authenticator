package authn

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/Stratoscale/zks-authenticator/internal/credentials"
	"github.com/Stratoscale/zks-authenticator/internal/zcompute"
)

type fakeIdentity struct {
	login, assumedFrom, assumedRole, session string
}

func (f *fakeIdentity) PasswordLogin(_ context.Context, domain, project, user, _ string) (*zcompute.Token, error) {
	f.login = domain + "/" + project + "/" + user
	return &zcompute.Token{Value: "login-token"}, nil
}

func (f *fakeIdentity) AssumeRole(_ context.Context, token, role, session string) (*zcompute.Token, error) {
	f.assumedFrom, f.assumedRole, f.session = token, role, session
	return &zcompute.Token{Value: "role-token"}, nil
}

type fakeIMDS struct{ called bool }

func (f *fakeIMDS) InstanceProfileToken(context.Context) (*zcompute.Token, error) {
	f.called = true
	return &zcompute.Token{Value: "imds-token"}, nil
}

func TestLoginPrefersTokenOverPassword(t *testing.T) {
	id := &fakeIdentity{}
	tok, src, err := Login(context.Background(), &credentials.Credentials{Token: "t", Username: "u", Password: "p"}, id, nil)
	if err != nil || tok.Value != "t" || src != SourceToken || id.login != "" {
		t.Fatalf("got %v %v %v, login %q", tok, src, err, id.login)
	}
}

func TestLoginPasswordNeedsDomainAndProject(t *testing.T) {
	_, _, err := Login(context.Background(), &credentials.Credentials{Username: "u", Password: "p"}, &fakeIdentity{}, nil)
	if err == nil {
		t.Fatal("want an error without domain and project")
	}
}

func TestLoginAssumesRoleOnTopOfBase(t *testing.T) {
	id := &fakeIdentity{}
	c := &credentials.Credentials{Username: "u", Password: "p", Domain: "d", Project: "pr", Role: "r", SessionName: "s"}
	tok, src, err := Login(context.Background(), c, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Value != "role-token" || src != SourceLogin || id.login != "d/pr/u" ||
		id.assumedFrom != "login-token" || id.assumedRole != "r" || id.session != "s" {
		t.Fatalf("got %v %v, identity %+v", tok, src, id)
	}
}

func TestLoginFallsBackToInstanceProfileOnlyWhenAllowed(t *testing.T) {
	imds := &fakeIMDS{}
	tok, src, err := Login(context.Background(), &credentials.Credentials{}, &fakeIdentity{}, imds)
	if err != nil || tok.Value != "imds-token" || src != SourceMetadata {
		t.Fatalf("got %v %v %v", tok, src, err)
	}
	if _, _, err := Login(context.Background(), &credentials.Credentials{}, &fakeIdentity{}, nil); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("got %v, want ErrNoCredentials", err)
	}
}

func TestDefaultSessionNameIsAcceptedByZKS(t *testing.T) {
	name := DefaultSessionName("user name/with:odd*chars-and-a-very-long-suffix-that-goes-past-sixty-four-characters")
	if !regexp.MustCompile(`^[\w+=,.@-]{2,64}$`).MatchString(name) {
		t.Fatalf("%q is not a valid role session name", name)
	}
}

func TestDefaultSessionNameWithoutAnyUserIsSymps(t *testing.T) {
	t.Setenv("USER", "")
	t.Setenv("USERNAME", "")
	if name := DefaultSessionName(""); !strings.HasSuffix(name, "-symp") {
		t.Fatalf("got %q, want symp's <host>-symp", name)
	}
}
