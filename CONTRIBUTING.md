# Contributing

## Issues

Open an issue before a large change, so the approach can be agreed first. Report security
vulnerabilities as described in [SECURITY.md](SECURITY.md), never in a public issue.

## Pull requests

1. Fork the repository and branch from `main`.
2. Keep each commit one logical change with a clear subject; PRs are rebase-merged, so the
   commits land on `main` as they are.
3. Add or update tests for the behavior you change, and update the README when a command, flag or
   behavior changes.
4. Run `make test` and `make lint`. Lint needs [golangci-lint](https://golangci-lint.run) v2; CI
   runs the version set in [.github/workflows/ci.yml](.github/workflows/ci.yml).
5. Open the PR against `main` and fill in the template. A maintainer listed in
   [.github/CODEOWNERS](.github/CODEOWNERS) reviews it.

## Releases

A maintainer pushes a version tag from `main`, such as `v0.1.0`, and
[.github/workflows/release.yml](.github/workflows/release.yml) publishes the release. A tag such as
`v0.1.0-rc.1` publishes a prerelease.

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).

## License

By contributing you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
