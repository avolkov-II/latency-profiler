//! Utility functions for logging, percentile parsing, and common helpers.

use anyhow::{Context, Result};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing_subscriber::EnvFilter;

/// Initialize structured logging with sensible defaults for a CLI tool.
pub fn init_logging() {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("latency_profiler=info,warn"));

    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(true)
        .with_thread_ids(true)
        .with_file(true)
        .with_line_number(true)
        .init();
}

/// Parse a comma-separated list of percentile values.
///
/// Accepts values like "50,90,95,99,99.9,99.99".
/// Returns a sorted vector of f64 percentiles in [0.0, 100.0].
pub fn parse_percentiles(input: &str) -> Result<Vec<f64>> {
    let mut percentiles: Vec<f64> = input
        .split(',')
        .map(|s| {
            s.trim()
                .parse::<f64>()
                .with_context(|| format!("Invalid percentile value: '{}'", s))
        })
        .collect::<Result<Vec<_>>>()?;

    // Validate range
    for &p in &percentiles {
        if p < 0.0 || p > 100.0 {
            anyhow::bail!("Percentile {} is out of range [0, 100]", p);
        }
    }

    percentiles.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    Ok(percentiles)
}

/// Compute the wall clock time corresponding to a monotonic timestamp.
/// Uses `CLOCK_MONOTONIC` offset estimated at startup.
pub fn monotonic_to_wall(mono_ns: u64) -> u64 {
    use std::sync::OnceLock;

    static OFFSET: OnceLock<i64> = OnceLock::new();

    let offset = OFFSET.get_or_init(|| {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let now_ns = now.as_nanos() as i64;

        let mono = get_monotonic_ns() as i64;
        now_ns - mono
    });

    (mono_ns as i64 + offset) as u64
}

/// Get current CLOCK_MONOTONIC in nanoseconds via libc.
pub fn get_monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let ret = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if ret != 0 {
        tracing::warn!("clock_gettime failed, falling back to std");
        return std::time::Instant::now()
            .elapsed()
            .as_nanos() as u64;
    }
    (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
}

/// Format nanoseconds into a human-readable string.
pub fn format_latency(ns: u64) -> String {
    if ns < 1_000 {
        format!("{}ns", ns)
    } else if ns < 1_000_000 {
        format!("{:.2}µs", ns as f64 / 1_000.0)
    } else if ns < 1_000_000_000 {
        format!("{:.2}ms", ns as f64 / 1_000_000.0)
    } else {
        format!("{:.4}s", ns as f64 / 1_000_000_000.0)
    }
}

/// Ensure the parent directory for a file path exists.
pub fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create directory {:?}", parent))?;
        }
    }
    Ok(())
}

/// Compute the median of a sorted slice.
pub fn median(sorted: &[u64]) -> f64 {
    let len = sorted.len();
    if len == 0 {
        return 0.0;
    }
    if len % 2 == 0 {
        let mid = len / 2;
        (sorted[mid - 1] + sorted[mid]) as f64 / 2.0
    } else {
        sorted[len / 2] as f64
    }
}

/// Compute mean of values.
pub fn mean(values: &[u64]) -> f64 {
    let len = values.len();
    if len == 0 {
        return 0.0;
    }
    let sum: u128 = values.iter().map(|&v| v as u128).sum();
    sum as f64 / len as f64
}

/// Compute standard deviation.
pub fn stddev(values: &[u64], mean_val: f64) -> f64 {
    let len = values.len();
    if len <= 1 {
        return 0.0;
    }
    let variance: f64 = values
        .iter()
        .map(|&v| {
            let diff = v as f64 - mean_val;
            diff * diff
        })
        .sum::<f64>()
        / (len - 1) as f64;
    variance.sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_percentiles_simple() {
        let p = parse_percentiles("50,90,99").unwrap();
        assert_eq!(p, vec![50.0, 90.0, 99.0]);
    }

    #[test]
    fn test_parse_percentiles_with_decimals() {
        let p = parse_percentiles("99.9,99.99").unwrap();
        assert!((p[0] - 99.9).abs() < 1e-10);
        assert!((p[1] - 99.99).abs() < 1e-10);
    }

    #[test]
    fn test_parse_percentiles_out_of_range() {
        assert!(parse_percentiles("101").is_err());
        assert!(parse_percentiles("-1").is_err());
    }

    #[test]
    fn test_format_latency() {
        assert_eq!(format_latency(500), "500ns");
        assert_eq!(format_latency(1500), "1.50µs");
        assert_eq!(format_latency(1_500_000), "1.50ms");
        assert_eq!(format_latency(2_000_000_000), "2.0000s");
    }

    #[test]
    fn test_median_even() {
        let data = vec![1, 2, 3, 4];
        assert!((median(&data) - 2.5).abs() < 1e-10);
    }

    #[test]
    fn test_median_odd() {
        let data = vec![1, 2, 3, 4, 5];
        assert!((median(&data) - 3.0).abs() < 1e-10);
    }

    #[test]
    fn test_mean_and_stddev() {
        let data = vec![2, 4, 4, 4, 5, 5, 7, 9];
        let m = mean(&data);
        assert!((m - 5.0).abs() < 1e-10);
        let sd = stddev(&data, m);
        assert!((sd - 2.0).abs() < 1e-10);
    }
}
