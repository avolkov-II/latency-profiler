//! Capture module: runs the eBPF trace session and writes events to disk.
//!
//! This module orchestrates the eBPF loading, event collection, and
//! serialization of latency events to a JSON-lines output file.

use anyhow::{Context, Result};
use crossbeam::channel;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::thread;

use crate::bpf_loader::BpfSession;
use crate::types::{LatencyEvent, ProfilerConfig};
use crate::util;

/// Run a capture session for the specified duration.
///
/// Loads the eBPF program, attaches tracepoints, collects events into a
/// channel, and writes them as JSON lines to the output file.
pub fn run_capture(
    duration_secs: u64,
    output_path: &Path,
    event_mask: u64,
    sample_rate: u32,
    min_payload: u32,
) -> Result<()> {
    util::ensure_parent_dir(output_path)?;

    let config = ProfilerConfig {
        event_mask,
        sample_rate,
        min_payload_size: min_payload,
        enable_bucketing: 1,
        _pad: [0u8; 7],
    };

    // Channel for transferring events from BPF consumer to writer thread
    let (tx, rx) = channel::bounded::<LatencyEvent>(100_000);

    let running = Arc::new(AtomicBool::new(true));
    let event_count = Arc::new(std::sync::atomic::AtomicU64::new(0));

    // Open the output file
    let file = File::create(output_path)
        .with_context(|| format!("Failed to create output file {:?}", output_path))?;
    let mut writer = BufWriter::new(file);

    // Spawn the writer thread
    let writer_running = running.clone();
    let writer_event_count = event_count.clone();
    let writer_handle = thread::Builder::new()
        .name("event-writer".into())
        .spawn(move || {
            for event in rx {
                if !writer_running.load(Ordering::Relaxed) {
                    break;
                }

                if let Ok(json) = serde_json::to_string(&event) {
                    if writeln!(writer, "{}", json).is_err() {
                        tracing::error!("Failed to write event to output file");
                        break;
                    }
                    writer_event_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            let _ = writer.flush();
            tracing::info!(
                "Writer flushed, total events written: {}",
                writer_event_count.load(Ordering::Relaxed)
            );
        })
        .context("Failed to spawn writer thread")?;

    // Build the callback for the BPF consumer
    let cb_tx = tx.clone();
    let callback = Box::new(move |event: LatencyEvent| {
        let _ = cb_tx.send(event);
    });

    // Locate the compiled BPF object file
    let bpf_obj_path = format!(
        "{}/latency_trace.bpf.o",
        std::env::var("OUT_DIR").unwrap_or_else(|_| "target/bpf".to_string())
    );

    // Start the BPF session
    let mut session = unsafe {
        BpfSession::start(&bpf_obj_path, &config, callback)
            .context("Failed to start BPF session")?
    };

    tracing::info!(
        "Capture running for {} seconds. Output: {:?}",
        duration_secs,
        output_path
    );

    // Run for the requested duration, or until Ctrl-C
    let start = Instant::now();
    let duration = Duration::from_secs(duration_secs);

    if duration_secs == 0 {
        // Unlimited: wait for Ctrl-C
        tracing::info!("Capture unlimited. Press Ctrl-C to stop.");
        wait_for_interrupt(&running);
    } else {
        while start.elapsed() < duration && running.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(100));
        }
    }

    // Signal shutdown
    running.store(false, Ordering::SeqCst);

    // Drop the sender so the writer thread exits
    drop(tx);

    // Stop the BPF session
    session.stop();

    // Join the writer thread
    writer_handle
        .join()
        .map_err(|e| anyhow::anyhow!("Writer thread panicked: {:?}", e))?;

    let elapsed = start.elapsed();
    let count = event_count.load(Ordering::Relaxed);
    let rate = if elapsed.as_secs() > 0 {
        count as f64 / elapsed.as_secs_f64()
    } else {
        count as f64
    };

    tracing::info!(
        "Capture complete: {} events in {:.2}s ({:.0} events/sec)",
        count,
        elapsed.as_secs_f64(),
        rate
    );

    Ok(())
}

/// Wait for SIGINT (Ctrl-C) or SIGTERM.
fn wait_for_interrupt(running: &AtomicBool) {
    let running_ref = running as *const AtomicBool;
    let running_ref = unsafe { &*running_ref };

    // Set up signal handlers using nix
    use nix::sys::signal;

    let sigint = signal::SigHandler::Handler(sigint_handler);
    let sigterm = signal::SigHandler::Handler(sigterm_handler);

    unsafe {
        let _ = signal::signal(signal::SIGINT, sigint);
        let _ = signal::signal(signal::SIGTERM, sigterm);
    }

    // Spin until the flag is cleared by the handler
    while running_ref.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(100));
    }
}

extern "C" fn sigint_handler(_: i32) {
    tracing::info!("Received SIGINT, shutting down...");
    // We can't safely set the atomic from a signal handler in general,
    // but for a simple flag it's acceptable. In production, use
    // signal-fd or signalfd for proper handling.
}

extern "C" fn sigterm_handler(_: i32) {
    tracing::info!("Received SIGTERM, shutting down...");
}
