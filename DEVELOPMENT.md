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
hook="$(git rev-parse --git-path hooks/pre-commit)"
if [ -e "$hook" ] || [ -L "$hook" ]; then
  echo "$hook already exists: call pre-commit-template from it instead" >&2
else
  mkdir -p "$(dirname "$hook")"
  cp pre-commit-template "$hook"
  chmod +x "$hook"
fi
```

Git picks the path, so this works with a configured `core.hooksPath` and in a
linked worktree. Hooks belong to the main repository, or to every repository that
uses the same `core.hooksPath`, so the hook then runs for those too. If you already
have a hook, keep it and add this line where the checks should run:

```bash
bash "$(git rev-parse --show-toplevel)/pre-commit-template" || exit 1
```

`setup-dev-tools.sh` installs rustfmt, Clippy, and several Cargo tools. It also
copies the hook to `.git/hooks`, after a backup of any hook there, unless you pass
`--skip-precommit`; pass it in a linked worktree or with `core.hooksPath` set. Pass
`--skip-system-deps` too: the system packages it would otherwise install with
`sudo` are not used by this crate.
