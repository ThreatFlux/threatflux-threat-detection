# ThreatFlux Threat Detection

[![CI](https://github.com/ThreatFlux/threatflux-threat-detection/actions/workflows/ci.yml/badge.svg)](https://github.com/ThreatFlux/threatflux-threat-detection/actions/workflows/ci.yml)
[![Security](https://github.com/ThreatFlux/threatflux-threat-detection/actions/workflows/security.yml/badge.svg)](https://github.com/ThreatFlux/threatflux-threat-detection/actions/workflows/security.yml)
[![Crates.io](https://img.shields.io/crates/v/threatflux-threat-detection.svg)](https://crates.io/crates/threatflux-threat-detection)
[![docs.rs](https://docs.rs/threatflux-threat-detection/badge.svg)](https://docs.rs/threatflux-threat-detection)
[![MSRV](https://img.shields.io/badge/MSRV-1.95.0-orange.svg)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

An async Rust library that runs a file or byte buffer through one or more
detection engines and returns a single combined verdict: matches, a threat
level, classifications, indicators, and recommendations.

The result is evidence for a security review. It is not a malware verdict, a
sandbox, or a guarantee of coverage. A clean result only means the enabled
engines and rules found nothing.

## Contents

- [Detection engines](#detection-engines)
- [Install](#install)
- [Quick start](#quick-start)
- [Scanning targets](#scanning-targets)
- [Configuration](#configuration)
- [Result model](#result-model)
- [Limitations](#limitations)
- [Development](#development)
- [License](#license)

## Detection engines

| Engine or option | Cargo feature      | Default | Notes                                                        |
| ---------------- | ------------------ | :-----: | ------------------------------------------------------------ |
| Pattern matching | `pattern-matching` |   yes   | Fixed string and regex list; uses `aho-corasick` and `regex` |
| Built-in rules   | `builtin-rules`    |   yes   | Small offline YARA rule set; runs only with `yara-engine`    |
| YARA             | `yara-engine`      |   no    | Uses `yara-x`; needs no system library                       |
| ClamAV           | `clamav-engine`    |   no    | Needs a reachable `clamd` instance                           |
| Rule fetching    | `rule-management`  |   no    | Uses `git2` and `reqwest`; needs a C compiler to build       |
| Serialization    | `serde-support`    |   yes   | Serde derives on the public result types                     |

With the default features, only pattern matching runs. Turn on `yara-engine` to
use the built-in rules or your own:

```toml
threatflux-threat-detection = { version = "0.3", features = ["yara-engine"] }
```

`ThreatDetectorConfig` enables engines at runtime, but a runtime flag cannot
enable an engine that was not compiled in. `enable_yara` defaults to `true` and
is ignored unless the `yara-engine` feature is on.

`system-yara` and `system-clamav` are aliases of the engine features. `metrics`
and `async-scanning` currently add no functionality.

## Install

```toml
[dependencies]
threatflux-threat-detection = "0.3"
anyhow = "1" # for the return type of the examples
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

The minimum supported Rust version is 1.95.0.

### Migrating rule timestamps from 0.2

With `rule-management` enabled, `RuleSource::last_updated` is now
`Option<RuleTimestamp>`. Import `threatflux_threat_detection::rules::updater::RuleTimestamp`
and use `RuleTimestamp::now()` in place of `chrono::Utc::now()`. To convert an
in-memory Chrono value during migration, pass its RFC 3339 string to
`parse::<RuleTimestamp>()` and handle the result. `None` still means the source
has never been updated.

`RuleTimestamp` implements Serde whenever `rule-management` is enabled. It
reads legacy timestamp strings and writes UTC strings ending in `Z`, with the
same 0, 3, 6, or 9 fractional digits as 0.2. Numeric offsets normalize to UTC.
Signed years and leap seconds round-trip, including UTC dates from
`-262143-01-01` through `+262142-12-31`. Its ordering compares instants, so a
leap second follows the preceding ordinary second and precedes the next minute.

## Quick start

```rust,no_run
use threatflux_threat_detection::ThreatDetector;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let detector = ThreatDetector::new().await?;
    let analysis = detector.scan_data(b"sample bytes", Some("sample.bin")).await?;

    println!("threat level: {}", analysis.threat_level);
    println!("matches: {}", analysis.matches.len());
    for classification in &analysis.classifications {
        println!("classification: {classification:?}");
    }

    Ok(())
}
```

## Scanning targets

`scan_file` reads a path, and `scan_data` takes bytes you already hold.
`scan_with_rule` compiles YARA rule text and runs only those rules against a
`ScanTarget`. It needs the `yara-engine` feature with `enable_yara` set, and
returns `ThreatError::EngineNotAvailable` otherwise.

```rust,no_run
use threatflux_threat_detection::ThreatDetector;
use std::path::Path;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let detector = ThreatDetector::new().await?;
    let analysis = detector.scan_file(Path::new("./sample.bin")).await?;

    println!("{} matches", analysis.matches.len());
    Ok(())
}
```

Walk directories yourself and call `scan_file` per entry. `scan_directory` is
present but unfinished: it hands the directory to the engines as one target and
returns one combined analysis, without walking the tree or scanning any file in
it. That analysis can still carry an engine's own indicators, such as an
unavailable `clamd`.

## Configuration

```rust,no_run
use threatflux_threat_detection::{ThreatDetector, ThreatDetectorConfig};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = ThreatDetectorConfig {
        enable_yara: false,
        enable_clamav: false,
        enable_patterns: true,
        max_file_size: 32 * 1024 * 1024,
        scan_timeout: 60,
        max_concurrent_scans: 8,
        rule_sources: Vec::new(),
    };

    let detector = ThreatDetector::with_config(config).await?;
    println!("{} engines active", detector.engine_count());
    Ok(())
}
```

Defaults: YARA and pattern matching enabled, ClamAV disabled, a 100 MiB file
limit, a 300 second timeout, and 4 concurrent scans.

The ClamAV engine connects to `127.0.0.1:3310`. Set the `CLAMD_ADDRESS`
environment variable to use another `host:port`. It checks the connection once,
when the detector is created.

### External rules

`rule-management` reads rule text from HTTP(S), local Git, or file sources, but the
detector does not load it by itself: `ThreatDetectorConfig::rule_sources` is not
read yet, and `ThreatDetector::update_rules` does nothing. Pass the fetched text
to `ThreatDetector::scan_with_rule` or `YaraEngine::with_rules`. This example
needs the `rule-management` and `yara-engine` features:

```rust,no_run
use threatflux_threat_detection::rules::updater::{
    fetch_http_rules, RuleSource, RuleSourceType,
};
use threatflux_threat_detection::{ScanTarget, ThreatDetector};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let source = RuleSource {
        name: "team-rules".to_string(),
        url: "https://rules.example.com/team.yar".to_string(),
        source_type: RuleSourceType::Http,
        update_frequency_hours: 24,
        last_updated: None,
    };
    let rules = fetch_http_rules(&source).await?;

    let detector = ThreatDetector::new().await?;
    let target = ScanTarget::File("./sample.bin".into());
    let analysis = detector.scan_with_rule(target, &rules).await?;
    println!("{} matches", analysis.matches.len());
    Ok(())
}
```

## Result model

`scan_file`, `scan_data`, and `scan_with_rule` return a `ThreatAnalysis`;
`scan_directory` returns a `Vec` of them:

- `matches`: per-engine rule matches.
- `threat_level`: `None`, `Clean`, `Suspicious`, `Malicious`, or `Critical`.
- `classifications`: threat categories derived from the matches.
- `indicators`: individual indicators with a type and severity.
- `scan_stats`: counts and timing for the scan.
- `recommendations`: suggested follow-up actions.

## Limitations

- `scan_directory` does not walk a directory yet, as described above.
- `max_file_size` and `max_concurrent_scans` are carried in `ScanConfig` but no
  engine enforces them today. `scan_timeout` is applied by the ClamAV engine
  only.
- `ScanStatistics::rules_evaluated` and `patterns_matched` are always zero in
  `scan_file` and `scan_data` results; per-engine counts are not combined yet.
- An engine failure is logged and skipped rather than failing the scan, so a
  clean result can mean an engine never ran. If `clamd` was unreachable when the
  detector was created, the result carries a low-severity indicator instead of an
  error.
- `ThreatDetector::default()` has no engines, so a scan that succeeds has
  detected nothing and reports a clean result. `scan_file` still returns an error
  for a missing file, and `scan_with_rule` returns
  `ThreatError::EngineNotAvailable`. Use `new` or `with_config`.
- The built-in rule set is a small offline baseline, not a maintained feed.
- ClamAV support requires a reachable `clamd`; the library does not start one.
- `git2` is built without HTTPS or SSH support, so a `Git` rule source must be a
  local path or `file://` URL. Clone a remote rule repository yourself first.
- Pattern and rule matches are heuristics and produce both false positives and
  false negatives.

## Development

See [DEVELOPMENT.md](DEVELOPMENT.md) for the local toolchain setup and
[CONTRIBUTING.md](CONTRIBUTING.md) for the contribution workflow. Report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md);
participation is covered by the [Code of Conduct](CODE_OF_CONDUCT.md).

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
```

## License

Licensed under the MIT License. See [LICENSE](LICENSE) for details.
