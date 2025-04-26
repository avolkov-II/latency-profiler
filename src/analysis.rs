//! Analysis module: processes captured trace data and computes latency statistics.
//!
//! Reads a JSON-lines file of `LatencyEvent`s, groups them by flow_id,
//! computes latency deltas between consecutive events in each flow,
//! and produces aggregated statistics with percentiles.

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::types::{AnalysisReport, EventType, LatencyEvent, LatencySample, LatencyStats};
use crate::util;

/// Run analysis on a captured trace file.
pub fn run_analysis(
    input_path: &Path,
    output_path: &Path,
    percentiles: &[f64],
    filter_flow_id: Option<u64>,
) -> Result<()> {
    util::ensure_parent_dir(output_path)?;

    // Read all events from the JSON-lines file
    let events = read_events(input_path)?;
    tracing::info!("Read {} events from {:?}", events.len(), input_path);

    // Filter by flow ID if specified
    let events: Vec<LatencyEvent> = if let Some(flow_id) = filter_flow_id {
        events.into_iter().filter(|e| e.flow_id == flow_id).collect()
    } else {
        events
    };

    if events.is_empty() {
        anyhow::bail!("No events found (filter may be too restrictive)");
    }

    // Compute latency samples from consecutive events in each flow
    let samples = compute_latency_samples(&events);
    tracing::info!("Computed {} latency samples", samples.len());

    if samples.is_empty() {
        anyhow::bail!(
            "No latency samples could be computed. Ensure events have matching flow_ids."
        );
    }

    // Group samples by flow_id
    let mut flow_map: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut all_latencies: Vec<u64> = Vec::with_capacity(samples.len());
    let mut pair_map: HashMap<String, Vec<u64>> = HashMap::new();

    for sample in &samples {
        flow_map
            .entry(sample.flow_id)
            .or_default()
            .push(sample.latency_ns);

        all_latencies.push(sample.latency_ns);

        let pair_key = format!(
            "{} -> {}",
            sample.start_type.as_str(),
            sample.end_type.as_str()
        );
        pair_map
            .entry(pair_key)
            .or_default()
            .push(sample.latency_ns);
    }

    // Compute statistics per flow
    let mut per_flow: HashMap<u64, LatencyStats> = HashMap::new();
    for (&flow_id, latencies) in &flow_map {
        let stats = compute_stats(
            &format!("flow_{}", flow_id),
            latencies,
            percentiles,
        );
        per_flow.insert(flow_id, stats);
    }

    // Compute overall statistics
    let overall = compute_stats("overall", &all_latencies, percentiles);

    // Compute per-event-pair statistics
    let mut per_event_pair: HashMap<String, LatencyStats> = HashMap::new();
    for (pair_key, latencies) in &pair_map {
        let stats = compute_stats(pair_key, latencies, percentiles);
        per_event_pair.insert(pair_key.clone(), stats);
    }

    // Determine time range
    let start_time_ns = events.first().map(|e| e.timestamp_ns).unwrap_or(0);
    let end_time_ns = events.last().map(|e| e.timestamp_ns).unwrap_or(0);

    // Build the report
    let report = AnalysisReport {
        total_events: events.len() as u64,
        total_samples: samples.len() as u64,
        start_time_ns,
        end_time_ns,
        per_flow,
        overall,
        per_event_pair,
    };

    // Write the report
    let output_file = File::create(output_path)
        .with_context(|| format!("Failed to create output file {:?}", output_path))?;
    serde_json::to_writer_pretty(output_file, &report)
        .context("Failed to write analysis report")?;

    // Print summary to stdout
    print_summary(&report);

    Ok(())
}

/// Read events from a JSON-lines file.
fn read_events(path: &Path) -> Result<Vec<LatencyEvent>> {
    let file = File::open(path)
        .with_context(|| format!("Failed to open input file {:?}", path))?;
    let reader = BufReader::new(file);
    let mut events = Vec::new();

    for (line_num, line) in reader.lines().enumerate() {
        let line = line.with_context(|| {
            format!("Failed to read line {} from {:?}", line_num + 1, path)
        })?;

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let event: LatencyEvent = serde_json::from_str(trimmed).with_context(|| {
            format!(
                "Failed to parse event at line {}: '{}'",
                line_num + 1,
                &trimmed[..trimmed.len().min(80)]
            )
        })?;

        events.push(event);
    }

    // Sort events by timestamp for proper sequencing
    events.sort_by_key(|e| e.timestamp_ns);

    Ok(events)
}

/// Compute latency samples by pairing consecutive events in each flow.
///
/// For each flow, we take every pair of consecutive events (e_i, e_{i+1})
/// and compute the time delta. This gives us per-hop latency measurements.
fn compute_latency_samples(events: &[LatencyEvent]) -> Vec<LatencySample> {
    // Group events by flow_id
    let mut flow_events: HashMap<u64, Vec<&LatencyEvent>> = HashMap::new();
    for event in events {
        flow_events
            .entry(event.flow_id)
            .or_default()
            .push(event);
    }

    let mut samples = Vec::new();

    for (_flow_id, flow_events) in &flow_events {
        // Events within a flow are already sorted by timestamp
        for window in flow_events.windows(2) {
            let prev = window[0];
            let curr = window[1];

            // Sanity check: timestamp must be monotonically increasing
            if curr.timestamp_ns < prev.timestamp_ns {
                tracing::warn!(
                    "Non-monotonic timestamps in flow {}: {} >= {}",
                    prev.flow_id,
                    prev.timestamp_ns,
                    curr.timestamp_ns
                );
                continue;
            }

            let latency_ns = curr.timestamp_ns - prev.timestamp_ns;

            // Filter out obviously spurious measurements (> 1 second)
            if latency_ns > 1_000_000_000 {
                tracing::debug!(
                    "Dropping spurious latency {}ns (>1s) in flow {}",
                    latency_ns,
                    prev.flow_id
                );
                continue;
            }

            samples.push(LatencySample {
                flow_id: prev.flow_id,
                start_type: prev.event_type,
                end_type: curr.event_type,
                latency_ns,
                end_timestamp_ns: curr.timestamp_ns,
                seq_num: curr.seq_num,
                cpu_id: curr.cpu_id,
                pid: curr.pid,
            });
        }
    }

    samples
}

/// Compute latency statistics for a set of latency values.
fn compute_stats(label: &str, latencies: &[u64], percentiles: &[f64]) -> LatencyStats {
    let count = latencies.len() as u64;
    if count == 0 {
        return LatencyStats {
            label: label.to_string(),
            count: 0,
            min_ns: 0,
            max_ns: 0,
            mean_ns: 0.0,
            stddev_ns: 0.0,
            percentiles: HashMap::new(),
        };
    }

    let mut sorted = latencies.to_vec();
    sorted.sort_unstable();

    let min_ns = sorted[0];
    let max_ns = sorted[sorted.len() - 1];
    let mean_ns = util::mean(&sorted);
    let stddev_ns = util::stddev(&sorted, mean_ns);

    let mut percentile_map = HashMap::new();
    for &p in percentiles {
        let idx = ((p / 100.0) * (sorted.len() - 1) as f64).round() as usize;
        let idx = idx.min(sorted.len() - 1);
        let key = format!("p{}", p);
        percentile_map.insert(key, sorted[idx]);
    }

    LatencyStats {
        label: label.to_string(),
        count,
        min_ns,
        max_ns,
        mean_ns,
        stddev_ns,
        percentiles: percentile_map,
    }
}

/// Print a human-readable summary of the analysis report to stdout.
fn print_summary(report: &AnalysisReport) {
    println!("\n=== Latency Analysis Report ===");
    println!(
        "Total events: {} | Samples: {}",
        report.total_events, report.total_samples
    );

    let duration_ns = report.end_time_ns - report.start_time_ns;
    println!(
        "Time range: {} ({})",
        util::format_latency(duration_ns),
        if duration_ns > 0 {
            format!("{:.2}s", duration_ns as f64 / 1_000_000_000.0)
        } else {
            "instant".to_string()
        }
    );

    println!("\n--- Overall ---");
    print_stats(&report.overall);

    if !report.per_event_pair.is_empty() {
        println!("\n--- Per Event Pair ---");
        let mut pairs: Vec<(&String, &LatencyStats)> = report.per_event_pair.iter().collect();
        pairs.sort_by(|a, b| b.1.count.cmp(&a.1.count));
        for (pair, stats) in &pairs[..pairs.len().min(10)] {
            println!("  {}: {} samples", pair, stats.count);
            println!(
                "    min={}  max={}  mean={}  p50={}  p99={}",
                util::format_latency(stats.min_ns),
                util::format_latency(stats.max_ns),
                util::format_latency(stats.mean_ns as u64),
                util::format_latency(
                    *stats.percentiles.get("p50").unwrap_or(&0)
                ),
                util::format_latency(
                    *stats.percentiles.get("p99").unwrap_or(&0)
                ),
            );
        }
    }

    if !report.per_flow.is_empty() {
        println!("\n--- Per Flow (top 5 by count) ---");
        let mut flows: Vec<(&u64, &LatencyStats)> = report.per_flow.iter().collect();
        flows.sort_by(|a, b| b.1.count.cmp(&a.1.count));
        for (flow_id, stats) in &flows[..flows.len().min(5)] {
            println!("  Flow {}: {} samples", flow_id, stats.count);
            println!(
                "    min={}  max={}  mean={}  p99={}",
                util::format_latency(stats.min_ns),
                util::format_latency(stats.max_ns),
                util::format_latency(stats.mean_ns as u64),
                util::format_latency(
                    *stats.percentiles.get("p99").unwrap_or(&0)
                ),
            );
        }
    }

    println!();
}

/// Print a single stats block.
fn print_stats(stats: &LatencyStats) {
    println!(
        "  Count: {} | Min: {} | Max: {} | Mean: {} | StdDev: {}",
        stats.count,
        util::format_latency(stats.min_ns),
        util::format_latency(stats.max_ns),
        util::format_latency(stats.mean_ns as u64),
        util::format_latency(stats.stddev_ns as u64),
    );

    let mut pcts: Vec<(&String, &u64)> = stats.percentiles.iter().collect();
    pcts.sort_by(|a, b| {
        a.0.trim_start_matches('p')
            .parse::<f64>()
            .unwrap_or(0.0)
            .partial_cmp(
                &b.0.trim_start_matches('p').parse::<f64>().unwrap_or(0.0),
            )
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let pct_str: Vec<String> = pcts
        .iter()
        .map(|(k, v)| format!("{}={}", k, util::format_latency(**v)))
        .collect();
    println!("  Percentiles: {}", pct_str.join(", "));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_latency_samples_simple() {
        let events = vec![
            LatencyEvent {
                timestamp_ns: 1000,
                flow_id: 1,
                event_type: EventType::MsgSend,
                cpu_id: 0,
                pid: 100,
                tid: 100,
                payload_size: 64,
                seq_num: 1,
                label: "send".into(),
            },
            LatencyEvent {
                timestamp_ns: 2000,
                flow_id: 1,
                event_type: EventType::MsgRecv,
                cpu_id: 1,
                pid: 200,
                tid: 200,
                payload_size: 64,
                seq_num: 2,
                label: "recv".into(),
            },
        ];

        let samples = compute_latency_samples(&events);
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].latency_ns, 1000);
        assert_eq!(samples[0].start_type, EventType::MsgSend);
        assert_eq!(samples[0].end_type, EventType::MsgRecv);
    }

    #[test]
    fn test_compute_latency_samples_multiple_flows() {
        let events = vec![
            LatencyEvent {
                timestamp_ns: 100,
                flow_id: 1,
                event_type: EventType::MsgSend,
                cpu_id: 0,
                pid: 100,
                tid: 100,
                payload_size: 0,
                seq_num: 1,
                label: "".into(),
            },
            LatencyEvent {
                timestamp_ns: 200,
                flow_id: 1,
                event_type: EventType::MsgRecv,
                cpu_id: 1,
                pid: 200,
                tid: 200,
                payload_size: 0,
                seq_num: 2,
                label: "".into(),
            },
            LatencyEvent {
                timestamp_ns: 150,
                flow_id: 2,
                event_type: EventType::QueueEnqueue,
                cpu_id: 0,
                pid: 100,
                tid: 101,
                payload_size: 0,
                seq_num: 1,
                label: "".into(),
            },
            LatencyEvent {
                timestamp_ns: 350,
                flow_id: 2,
                event_type: EventType::QueueDequeue,
                cpu_id: 1,
                pid: 200,
                tid: 201,
                payload_size: 0,
                seq_num: 2,
                label: "".into(),
            },
        ];

        let samples = compute_latency_samples(&events);
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].flow_id, 1);
        assert_eq!(samples[0].latency_ns, 100);
        assert_eq!(samples[1].flow_id, 2);
        assert_eq!(samples[1].latency_ns, 200);
    }

    #[test]
    fn test_compute_stats_basic() {
        let latencies = vec![100, 200, 300, 400, 500];
        let percentiles = vec![50.0, 90.0, 99.0];
        let stats = compute_stats("test", &latencies, &percentiles);

        assert_eq!(stats.count, 5);
        assert_eq!(stats.min_ns, 100);
        assert_eq!(stats.max_ns, 500);
        assert!((stats.mean_ns - 300.0).abs() < 1e-10);
        assert_eq!(*stats.percentiles.get("p50").unwrap(), 300);
        assert_eq!(*stats.percentiles.get("p90").unwrap(), 500);
        assert_eq!(*stats.percentiles.get("p99").unwrap(), 500);
    }

    #[test]
    fn test_analysis_empty_events() {
        let samples = compute_latency_samples(&[]);
        assert!(samples.is_empty());
    }
}
