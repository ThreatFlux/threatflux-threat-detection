# Contributing

Thank you for improving ThreatFlux Threat Detection. Bug reports, documentation fixes,
tests, and focused implementation changes are welcome.

By participating, you agree to follow the
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). Report security issues privately as
described in [`SECURITY.md`](SECURITY.md).

## Before opening an issue

- Search existing issues and pull requests.
- Confirm the behavior on the latest release or `main`.
- Reduce bugs to a small reproducible example when possible.
- Include the Rust version, crate version, enabled features, detection engine,
  and platform.

Do not attach live malware, customer samples, or private rule content to a
public report. Describe the trigger instead, or request a private channel.

## Development workflow

1. Fork the repository and create a branch from `main`.
2. Make one focused change with tests and documentation.
3. Run the checks described in [`DEVELOPMENT.md`](DEVELOPMENT.md).
4. Review the diff for generated files, credentials, and unrelated edits.
5. Open a pull request explaining the problem, approach, compatibility impact,
   and validation performed.

Use clear commit messages written in the imperative mood. Commit subjects follow
[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), because
release automation derives the next version from them: `fix:` produces a patch,
`feat:` a minor, and a `!` suffix or `BREAKING CHANGE:` trailer a major release.
While the crate is `0.x`, a breaking change produces a minor release instead.

## Local checks

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked
cargo test --all-features --locked
cargo test --no-default-features --locked
```

CI tests the default, no-default, and all-feature configurations on Linux, and
all features on macOS and Windows. The all-feature build needs no system
libraries and no running `clamd`. [`DEVELOPMENT.md`](DEVELOPMENT.md) covers the
other CI checks.

## Pull-request checklist

- [ ] Public behavior and compatibility impact are documented.
- [ ] Tests cover new behavior and regressions.
- [ ] Default, no-default, and all-feature configurations pass.
- [ ] Detection behavior changes are called out, including any change to threat
      levels or classifications for existing inputs.
- [ ] Formatting, Clippy, test, and dependency-policy checks pass.
- [ ] No generated build output, live malware, or sensitive sample data is
      included.

## Release process

Releases are automated. After CI and Security pass on `main`, `auto-release.yml`
derives the version from the conventional commits since the last tag and opens a
release pull request that updates the version. A changed dependency requirement
that the published crate ships also leads to at least a patch release, whatever
the commit type. Do not bump the version by hand in another pull request. The
release pull request does not edit `CHANGELOG.md`; move the `Unreleased` entries
into a dated section in a separate pull request before merging it.

Once the release pull request is merged and CI and Security pass on it, the
ThreatFlux automation GitHub App pushes the annotated release tag, and that
tag starts `release.yml`. It verifies the tag is on `main`, builds and tests the
release on Linux (x86_64 and arm64), macOS (arm64 and x86_64), and Windows,
generates a CycloneDX SBOM, and publishes the crate through crates.io trusted
publishing. No registry token is stored in GitHub. The crate, SBOM, package file
list, and `SHA256SUMS` are attached to the GitHub Release. A rerun skips a
version that is already on crates.io.

To rehearse a release without tagging or publishing anything:

```bash
gh workflow run auto-release.yml -f dry_run=true
gh workflow run release.yml --ref main -f dry_run=true
```
