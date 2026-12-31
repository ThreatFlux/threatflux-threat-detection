# Development

This guide covers local setup and checks for ThreatFlux Threat Detection. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the pull-request workflow.

## Prerequisites

- Rust, installed with [rustup](https://rustup.rs/). `rust-toolchain.toml` pins
  the development toolchain with rustfmt and Clippy; the minimum supported
  version is 1.95.0.
- Git
- Optional: `cargo-audit`, `cargo-deny`, `cargo-hack`, and `cargo-cyclonedx`
  for the policy, feature, and SBOM checks below
- Optional: [actionlint](https://github.com/rhysd/actionlint) 1.7.12, the version
  CI uses, for the workflow check. `setup-dev-tools.sh` does not install it.
- Optional: [cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov) 0.9.4 and
  the `llvm-tools-preview` component of rustup, for the coverage report

The crate needs no system libraries, but `rule-management` compiles bundled C
code and needs a C compiler. A running `clamd` is only needed to try the
`clamav-engine` feature against a real daemon; the tests do not require one.

## Checks

CI runs these on every pull request:

```bash
cargo fmt --all -- --check
cargo check --all-targets --locked
cargo check --all-targets --no-default-features --locked
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo clippy --all-targets --no-default-features --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps --locked
cargo test --locked
cargo test --no-default-features --locked
cargo test --all-features --locked
cargo package --locked
actionlint
cargo hack check --feature-powerset --depth 2 --locked
cargo audit --deny warnings
cargo deny check
```

CI also checks every target and feature with Rust 1.95.0, runs the all-feature
tests on Linux, macOS, and Windows, and compares the public API with the latest
published release using `cargo-semver-checks`. GitHub's dependency review rejects a pull
request that adds a vulnerable dependency.

On `main`, CI also generates a coverage report:

```bash
cargo llvm-cov --workspace --all-features --locked --lcov --output-path lcov.info
```

`make help` lists shorter aliases. The Make targets use default features, so they
do not replace the commands above.

## Layout

| Path | Contents |
| --- | --- |
| `src/lib.rs` | `ThreatDetector` and its configuration |
| `src/engines/` | YARA, ClamAV, and pattern-matching engines |
| `src/analysis/` | Threat-level scoring, classifications, and recommendations |
| `src/rules/` | Built-in YARA rules, `RuleManager`, and rule fetching |
| `src/types.rs` | Result types and the `DetectionEngine` trait |
| `tests/` | Integration tests |
| `scripts/prepare_api_baseline.py` | Prepares the baseline for the CI API check |

## Advisory ignores

`cargo audit` reads `.cargo/audit.toml` and `cargo deny` reads `deny.toml`. Keep
the two ignore lists in agreement, and record the dependency path and removal
condition with every entry.

## Git hook

`pre-commit-template` runs formatting, Clippy, tests, audit, deny, build, and
documentation checks before each commit. To use it:

```bash
hook="$(git rev-parse --git-common-dir)/hooks/pre-commit"
if git config core.hooksPath > /dev/null; then
  echo "core.hooksPath is set: add the lines below to your own hook" >&2
elif [ -e "$hook" ] || [ -L "$hook" ]; then
  echo "$hook already exists: add the lines below to it" >&2
else
  mkdir -p "$(dirname "$hook")"
  cp pre-commit-template "$hook"
  chmod +x "$hook"
fi
```

This installs the hook for this repository only, linked worktrees included. If you
have a hook already, or share one directory of hooks between repositories, keep it
and turn the checks on for this repository:

```bash
git config --local threatflux.precommit true
```

Then add these lines to your hook. Repositories without that setting skip them:

```bash
if [ "$(git config --local --type=bool threatflux.precommit)" = true ]; then
  bash "$(git rev-parse --show-toplevel)/pre-commit-template" || exit 1
fi
```

`setup-dev-tools.sh` installs rustfmt, Clippy, and several Cargo tools. It also
copies the hook to `.git/hooks`, after a backup of any hook there, unless you pass
`--skip-precommit`; pass it in a linked worktree or with `core.hooksPath` set. Pass
`--skip-system-deps` too: the system packages it would otherwise install with
`sudo` are not used by this crate.
