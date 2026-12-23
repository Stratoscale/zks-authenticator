# zks-authenticator

A kubectl credential plugin for ZKS, the managed Kubernetes service of Zadara zCompute. It signs in
to zCompute with the credentials the `symp` CLI uses, asks ZKS for a short-lived cluster token and
hands it to kubectl. The cluster grants what the caller's access entry allows.

## How it works

1. kubectl reads the kubeconfig and runs `zks-authenticator token` as a
   [client-go credential plugin](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#client-go-credential-plugins).
2. The plugin returns a cached cluster token if it has a valid one. Otherwise it signs in to
   zCompute, assumes a role if one is set, and asks ZKS for a token for the cluster.
3. kubectl sends the token to the cluster's API server.
4. The cluster's zks-controller verifies the token and authorizes the request by the access policies
   of the caller's access entry.

## Install

### From a release

[Releases](https://github.com/Stratoscale/zks-authenticator/releases) have binaries for macOS, Linux
and Windows, on amd64 and arm64. With the [GitHub CLI](https://cli.github.com), on an Apple silicon
Mac:

```sh
gh release download -R Stratoscale/zks-authenticator -p '*_darwin_arm64.tar.gz' -p checksums.txt
shasum -a 256 --ignore-missing -c checksums.txt
tar xzf zks-authenticator_*_darwin_arm64.tar.gz zks-authenticator
sudo install zks-authenticator /usr/local/bin/
```

On Linux, use `linux` in place of `darwin` and `sha256sum` in place of `shasum -a 256`. On Windows,
extract `zks-authenticator.exe` from the `.zip` into a directory on your `PATH`.

The binaries are not signed. macOS blocks one that a browser downloaded; to allow it, run
`xattr -d com.apple.quarantine zks-authenticator`.

### From source

With the Go version in [go.mod](go.mod) or later:

```sh
git clone https://github.com/Stratoscale/zks-authenticator.git
cd zks-authenticator
make build
sudo install bin/zks-authenticator /usr/local/bin/
zks-authenticator version
```

## Usage

Write a kubeconfig for the cluster, then use kubectl as usual:

```sh
zks-authenticator kubeconfig --profile <profile> --cluster-id <id> -o ~/.kube/zks-<id>
export KUBECONFIG=~/.kube/zks-<id>
kubectl auth whoami
```

The kubeconfig holds no credentials. It records the absolute path of the binary and the identity
flags given, and kubectl runs `zks-authenticator token` with them. Generate it again if the binary
moves. `-o` overwrites an existing file.

| Command      | What it does                                                     |
|--------------|------------------------------------------------------------------|
| `kubeconfig` | Prints a kubeconfig that runs `token`, or writes it with `-o`    |
| `token`      | Prints an `ExecCredential` with a cluster token; kubectl runs it |
| `flush`      | Removes every cached cluster and session token                   |
| `version`    | Prints the version                                               |

`token` and `kubeconfig` share these flags:

| Flag             | Meaning                                                          |
|------------------|------------------------------------------------------------------|
| `--cluster-id`   | ZKS cluster ID (required)                                        |
| `--profile`      | Credentials-file profile (default `default`)                     |
| `--url`          | zCompute URL                                                     |
| `--role`         | ID of a role to assume                                           |
| `--session-name` | Session name of the assumed role (default `<host>-<user>`)       |
| `--cacert`       | CA bundle that verifies the zCompute API certificate             |
| `--insecure`     | Do not verify the zCompute API certificate; use only for testing |

`kubeconfig` also takes `--server` and `--tls-server-name`, to reach the API server at another
address, and `--name`, for the cluster, user and context name.

## Credentials

Each setting comes from the first source that has it:

1. Flags: `--profile`, `--url`, `--role`, `--session-name`
2. Environment: `SYMP_PROFILE`, `SYMP_URL`, `SYMP_TOKEN`, `SYMP_USERNAME`, `SYMP_PASSWORD`,
   `SYMP_DOMAIN`, `SYMP_PROJECT`, `SYMP_ASSUME_ROLE`, `SYMP_SESSION_NAME`
3. The profile in `~/.symp/credentials`, or in the file `SYMP_CREDENTIALS_FILE` names

```ini
[lab]
url = https://zcompute.example.com
domain = my-account
project = my-project
username = me
password = secret
```

It then signs in with the first of these that is set:

1. A token
2. A username and password, with a domain and project
3. The profile's `process`: a program that prints a zCompute token
4. The VM's instance profile, only when no zCompute URL is set and it comes from instance metadata

A token in the environment replaces the profile's username, password and `process`. A username or
password in the environment replaces the profile's token and `process`.

Two switches are on when set to `1`, `true`, `yes` or `on`: `SYMP_INSECURE` acts as `--insecure`, and
`SYMP_DISABLE_IMDS` turns off instance metadata.

## Cache

Cluster tokens are cached in `zks-authenticator` under the user cache directory (`~/Library/Caches`
on macOS, `$XDG_CACHE_HOME` or `~/.cache` on Linux, `%LocalAppData%` on Windows). The files are
readable by the user only; on Windows that comes from the permissions of `%LocalAppData%`, which also
let administrators in. There is one file per identity, role, session and cluster. A token is reused while it is valid for at least another
minute. `token --no-cache` neither reads nor writes the cache.

The zCompute session token is cached there too, so a new cluster token does not need a new login. It
gives access to the zCompute API as you until it expires, so protect the directory as you protect
`~/.symp/credentials`. The token of a VM's instance profile, or one whose expiry is not known, is not
cached.

A cached token carries the access policies from when it was issued, so a policy change takes effect
when the token expires, after up to 15 minutes. To apply it on the next kubectl command, run:

```sh
zks-authenticator flush
```

`flush` removes the session tokens as well, so the next command signs in again.

After a 401, kubectl runs the plugin again from the same process, and the plugin fetches a new token
instead of the cached one. After a 403, which is what a policy change causes, kubectl does not.

The plugin recognizes such a retry by its parent process, so a script that runs
`zks-authenticator token` more than once gets a new token each time after the first.

## Troubleshooting

To see the plugin's own error, run it without kubectl. This prints a working token on success, so do
not share the output:

```sh
zks-authenticator token --no-cache --profile <profile> --cluster-id <id>
```

| Symptom | What to check |
|---------|---------------|
| `no zCompute URL` | Set `--url`, `SYMP_URL` or `url` in the profile |
| `no zCompute credentials` | The profile or environment has no token, login or `process` |
| `profile "<name>" not found` | The profile name, and the file `SYMP_CREDENTIALS_FILE` names |
| `x509: certificate signed by unknown authority` from the plugin | Pass the zCompute API's CA with `--cacert` when you generate the kubeconfig |
| kubectl says `Unauthorized` (401) | Run the command again: the plugin fetches a new token. If it persists, check that `--cluster-id` is the cluster the kubeconfig points to |
| kubectl says `Forbidden` (403) | The access entry's policies do not allow the request. If they changed recently, run `zks-authenticator flush` |
| kubectl cannot find the plugin's executable | The binary moved: generate the kubeconfig again |

## Development

```sh
make build   # bin/zks-authenticator, with the version from git describe
make test
make lint    # needs golangci-lint v2
make vulncheck    # known vulnerabilities, with govulncheck
make snapshot    # release archives in dist/, needs goreleaser v2
```

## Community and support

- Questions, bugs and feature requests: [open an issue](https://github.com/Stratoscale/zks-authenticator/issues)
- Contributions: [CONTRIBUTING.md](CONTRIBUTING.md)
- Vulnerabilities: report them privately, as described in [SECURITY.md](SECURITY.md)

Participation is governed by the [code of conduct](CODE_OF_CONDUCT.md).

## License

[Apache License 2.0](LICENSE)
