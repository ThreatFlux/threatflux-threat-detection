//! # ThreatFlux Threat Detection Library
//!
//! Runs a file or byte buffer through the enabled detection engines and returns
//! one combined [`ThreatAnalysis`]. The result is evidence for a security review,
//! not a malware verdict.
//!
//! ## Engines and features
//!
//! - `pattern-matching` (default): a fixed list of strings and regular expressions
//! - `yara-engine`: YARA-X, with the `builtin-rules` set and custom rules
//! - `clamav-engine`: a running `clamd` daemon
//! - `rule-management`: reads rule text from HTTP(S), local Git, or file sources
//! - `serde-support` (default): Serde derives on the public result types
//!
//! See the README for limitations, including unfinished directory scanning and
//! limits that the engines do not enforce.
//!
//! ## Quick Start
//!
//! ```rust
//! use threatflux_threat_detection::{ThreatDetector, ScanTarget};
//!
//! # #[tokio::main]
//! # async fn main() -> anyhow::Result<()> {
//! let detector = ThreatDetector::new().await?;
//!
//! // Scan memory data instead of a file
//! let test_data = b"This is test data for scanning";
//! let result = detector.scan_data(test_data, Some("test_file.txt")).await?;
//!
//! println!("Threat Level: {:?}", result.threat_level);
//! println!("Classifications: {:?}", result.classifications);
//! println!("Matches: {}", result.matches.len());
//! # Ok(())
//! # }
//! ```

pub mod analysis;
pub mod engines;
pub mod error;
pub mod rules;
pub mod types;

// Re-export main types
pub use error::{Result, ThreatError};
pub use types::{
    DetectionEngine, EngineConfig, IndicatorType, ScanConfig, ScanStatistics, ScanTarget, Severity,
    ThreatAnalysis, ThreatClassification, ThreatIndicator, ThreatLevel, YaraMatch,
};

use std::path::Path;
use std::sync::Arc;

/// Type alias for detection engine collection
pub type DetectionEngines = Vec<Box<dyn DetectionEngine>>;

/// Type alias for engine info collection  
pub type EngineInfoList = Vec<(String, String)>;

/// Main threat detection interface
pub struct ThreatDetector {
    engines: DetectionEngines,
    config: Arc<ScanConfig>,
}

/// Configuration for threat detection
#[derive(Debug, Clone)]
pub struct ThreatDetectorConfig {
    /// Enable YARA engine
    pub enable_yara: bool,
    /// Enable ClamAV engine
    pub enable_clamav: bool,
    /// Enable pattern matching
    pub enable_patterns: bool,
    /// Maximum file size to scan (bytes); not enforced by the engines yet
    pub max_file_size: u64,
    /// Scan timeout (seconds); applied by the ClamAV engine only
    pub scan_timeout: u64,
    /// Maximum concurrent scans; not enforced yet
    pub max_concurrent_scans: usize,
    /// Custom rule sources; not read yet
    pub rule_sources: Vec<String>,
}

impl Default for ThreatDetectorConfig {
    fn default() -> Self {
        Self {
            enable_yara: true,
            enable_clamav: false,
            enable_patterns: true,
            max_file_size: 100 * 1024 * 1024, // 100MB
            scan_timeout: 300,                // 5 minutes
            max_concurrent_scans: 4,
            rule_sources: Vec::new(),
        }
    }
}

impl ThreatDetector {
    /// Create a new threat detector with default configuration
    pub async fn new() -> Result<Self> {
        Self::with_config(ThreatDetectorConfig::default()).await
    }

    /// Create a new threat detector with custom configuration
    pub async fn with_config(config: ThreatDetectorConfig) -> Result<Self> {
        #[allow(unused_mut)]
        let mut engines: DetectionEngines = Vec::new();

        // Initialize YARA engine
        #[cfg(feature = "yara-engine")]
        if config.enable_yara {
            let yara_engine = engines::yara::YaraEngine::new().await?;
            engines.push(Box::new(yara_engine));
        }

        // Initialize ClamAV engine
        #[cfg(feature = "clamav-engine")]
        if config.enable_clamav {
            let clamav_engine = engines::clamav::ClamAVEngine::with_timeout(
                std::time::Duration::from_secs(config.scan_timeout),
            )
            .await?;
            engines.push(Box::new(clamav_engine));
        }

        // Initialize pattern matching engine
        #[cfg(feature = "pattern-matching")]
        if config.enable_patterns {
            let pattern_engine = engines::patterns::PatternEngine::new().await?;
            engines.push(Box::new(pattern_engine));
        }

        let scan_config = Arc::new(ScanConfig {
            max_file_size: config.max_file_size,
            scan_timeout: std::time::Duration::from_secs(config.scan_timeout),
            max_concurrent_scans: config.max_concurrent_scans,
        });

        Ok(Self {
            engines,
            config: scan_config,
        })
    }

    /// Scan a single file
    pub async fn scan_file<P: AsRef<Path>>(&self, path: P) -> Result<ThreatAnalysis> {
        let target = ScanTarget::File(path.as_ref().to_path_buf());
        self.scan(target).await
    }

    /// Scan data in memory
    pub async fn scan_data(&self, data: &[u8], name: Option<&str>) -> Result<ThreatAnalysis> {
        let target = ScanTarget::Memory {
            data: data.to_vec(),
            name: name.map(|n| n.to_string()),
        };
        self.scan(target).await
    }

    /// Placeholder for directory scanning
    ///
    /// Hands the directory to every engine as a single target and returns one
    /// combined analysis. It does not walk the tree, and no engine scans a
    /// directory target yet, so the files inside are not checked. The analysis can
    /// still carry an engine's own indicators, for example that the ClamAV daemon
    /// is unavailable.
    pub async fn scan_directory<P: AsRef<Path>>(&self, path: P) -> Result<Vec<ThreatAnalysis>> {
        let target = ScanTarget::Directory(path.as_ref().to_path_buf());

        // This would implement directory scanning logic
        // For now, return a placeholder
        let single_result = self.scan(target).await?;
        Ok(vec![single_result])
    }

    /// Scan with custom YARA rules only
    ///
    /// Returns [`ThreatError::EngineNotAvailable`] unless the `yara-engine`
    /// feature is compiled in and YARA is enabled in the configuration.
    pub async fn scan_with_rule(&self, target: ScanTarget, rule: &str) -> Result<ThreatAnalysis> {
        // Find YARA engine and use custom rule
        for engine in &self.engines {
            if engine.engine_type() == "YARA" {
                return engine.scan_with_custom_rule(target, rule).await;
            }
        }

        Err(ThreatError::engine_not_available("YARA"))
    }

    /// Core scanning logic
    async fn scan(&self, target: ScanTarget) -> Result<ThreatAnalysis> {
        let start_time = std::time::Instant::now();

        // Validate target exists if it's a file
        if let ScanTarget::File(path) = &target {
            if tokio::fs::metadata(path).await.is_err() {
                return Err(ThreatError::file(format!(
                    "File not found: {}",
                    path.display()
                )));
            }
        }

        let mut all_matches = Vec::new();
        let mut all_indicators = Vec::new();
        let mut classifications = std::collections::HashSet::new();

        // Run all engines
        for engine in &self.engines {
            match engine.scan(target.clone()).await {
                Ok(result) => {
                    all_matches.extend(result.matches);
                    all_indicators.extend(result.indicators);
                    classifications.extend(result.classifications);
                }
                Err(e) => {
                    log::warn!("Engine {} failed: {}", engine.engine_type(), e);
                }
            }
        }

        let scan_duration = start_time.elapsed();

        // Analyze results
        let threat_level = analysis::calculate_threat_level(&all_matches, &all_indicators);
        let classifications_vec: Vec<ThreatClassification> =
            classifications.iter().cloned().collect();
        let recommendations =
            analysis::generate_recommendations(&threat_level, &all_matches, &classifications_vec);

        let file_size = match &target {
            ScanTarget::File(path) => std::fs::metadata(path).map(|m| m.len()).unwrap_or(0),
            ScanTarget::Memory { data, .. } => u64::try_from(data.len()).unwrap_or(u64::MAX),
            ScanTarget::Directory(_) => 0,
        };

        Ok(ThreatAnalysis {
            matches: all_matches,
            threat_level,
            classifications: classifications.into_iter().collect(),
            indicators: all_indicators,
            scan_stats: ScanStatistics {
                scan_duration,
                rules_evaluated: 0,  // Would be populated by engines
                patterns_matched: 0, // Would be populated by engines
                file_size_scanned: file_size,
            },
            recommendations,
        })
    }

    /// Ask every engine to update its rules
    ///
    /// No built-in engine implements updates yet, so this currently does nothing.
    pub async fn update_rules(&mut self) -> Result<()> {
        for engine in &mut self.engines {
            if let Err(e) = engine.update_rules().await {
                log::warn!("Failed to update rules for {}: {}", engine.engine_type(), e);
            }
        }
        Ok(())
    }

    /// Get engine information
    pub fn get_engine_info(&self) -> EngineInfoList {
        self.engines
            .iter()
            .map(|e| (e.engine_type().to_string(), e.version().to_string()))
            .collect()
    }

    /// Get number of loaded engines
    pub fn engine_count(&self) -> usize {
        self.engines.len()
    }

    /// Get scan configuration
    pub fn get_config(&self) -> &ScanConfig {
        &self.config
    }
}

impl Default for ThreatDetector {
    /// Create a detector without any engines
    ///
    /// With no engines, a scan that succeeds has detected nothing and reports a
    /// clean result. [`scan_file`](Self::scan_file) still returns an error for a
    /// missing file, and [`scan_with_rule`](Self::scan_with_rule) returns
    /// [`ThreatError::EngineNotAvailable`]. Use [`ThreatDetector::new`] or
    /// [`ThreatDetector::with_config`] instead.
    fn default() -> Self {
        // Engine construction is async, so it cannot happen here.
        Self {
            engines: Vec::new(),
            config: Arc::new(ScanConfig {
                max_file_size: 100 * 1024 * 1024,
                scan_timeout: std::time::Duration::from_secs(300),
                max_concurrent_scans: 4,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_detector_creation() {
        let config = ThreatDetectorConfig {
            enable_yara: false, // Disable to avoid dependency issues in tests
            enable_clamav: false,
            enable_patterns: false,
            ..Default::default()
        };

        let detector = ThreatDetector::with_config(config).await;
        assert!(detector.is_ok());
    }

    #[test]
    fn test_config_defaults() {
        let config = ThreatDetectorConfig::default();
        assert!(config.enable_yara);
        assert!(!config.enable_clamav);
        assert!(config.enable_patterns);
        assert_eq!(config.max_file_size, 100 * 1024 * 1024);
        assert_eq!(config.scan_timeout, 300);
        assert_eq!(config.max_concurrent_scans, 4);
    }
}
