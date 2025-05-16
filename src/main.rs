//! latency-profiler: End-to-end latency measurement for distributed trading systems.
//!
//! This tool uses eBPF to trace network and application events, computes
//! latency distributions, and generates flame graph visualizations.
//!
//! Usage:
//!   latency-profiler record [options]   # Capture trace data
//!   latency-profiler analyze [options]  # Analyze captured data
//!   latency-profiler flamegraph [options]  # Generate flame graph SVG

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;

mod bpf_loader;
mod capture;
mod analysis;
mod flame;
mod types;
mod util;

/// Latency Profiler: Measure end-to-end latency in distributed trading systems.
#[derive(Parser, Debug)]
#[command(author = "Alexei Volkov <avolkov@fastmail.fm>")]
#[command(version = "0.1.0")]
#[command(about = "eBPF-based latency profiling for low-latency trading systems")]
#[command(long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Parser, Debug)]
enum Command {
    /// Capture latency trace events via eBPF
    Record {
        /// Duration in seconds to capture (0 = unlimited, Ctrl-C to stop)
        #[arg(short, long, default_value = "30")]
        duration: u64,

        /// Output file path for captured events (JSON lines)
        #[arg(short, long, default_value = "latency_trace.json")]
        output: PathBuf,

        /// Event type mask (bitmask: 1=send, 2=recv, 4=enqueue, 8=dequeue, 16=match, 32=route)
        #[arg(long, default_value = "63")]
        event_mask: u64,

        /// Sample every Nth event (1 = sample all)
        #[arg(long, default_value_t = 1)]
        sample_rate: u32,

        /// Minimum payload size to trace
        #[arg(long, default_value_t = 0)]
        min_payload: u32,

        /// Attach to specific PID (0 = all)
        #[arg(short, long, default_value_t = 0)]
        pid: i32,
    },

    /// Analyze captured trace data and compute latency statistics
    Analyze {
        /// Input trace file (JSON lines format)
        #[arg(short, long, default_value = "latency_trace.json")]
        input: PathBuf,

        /// Output report file
        #[arg(short, long, default_value = "report.json")]
        output: PathBuf,

        /// Latency percentiles to report (comma-separated)
        #[arg(long, default_value = "50,90,95,99,99.9,99.99")]
        percentiles: String,

        /// Filter by flow ID
        #[arg(long)]
        flow_id: Option<u64>,
    },

    /// Generate a flame graph SVG from trace data
    Flamegraph {
        /// Input trace file (JSON lines format)
        #[arg(short, long, default_value = "latency_trace.json")]
        input: PathBuf,

        /// Output SVG file
        #[arg(short, long, default_value = "flamegraph.svg")]
        output: PathBuf,

        /// Minimum frame width in pixels (frames smaller than this are dropped)
        #[arg(long, default_value_t = 1)]
        min_width: u32,

        /// Color palette (hot, mem, io, java)
        #[arg(long, default_value = "hot")]
        palette: String,
    },
}

fn main() -> Result<()> {
    // Initialize structured logging
    util::init_logging();

    let cli = Cli::parse();

    match cli.command {
        Command::Record {
            duration,
            output,
            event_mask,
            sample_rate,
            min_payload,
            pid: _pid,
        } => {
            tracing::info!(
                "Starting capture: duration={}s, event_mask={:#x}, sample_rate={}",
                duration,
                event_mask,
                sample_rate
            );
            capture::run_capture(duration, &output, event_mask, sample_rate, min_payload)?;
        }

        Command::Analyze {
            input,
            output,
            percentiles,
            flow_id,
        } => {
            tracing::info!("Analyzing trace: input={:?}", input);
            let parsed_percentiles = util::parse_percentiles(&percentiles)?;
            analysis::run_analysis(&input, &output, &parsed_percentiles, flow_id)?;
        }

        Command::Flamegraph {
            input,
            output,
            min_width,
            palette,
        } => {
            tracing::info!(
                "Generating flame graph: input={:?}, output={:?}",
                input,
                output
            );
            flame::generate_flamegraph(&input, &output, min_width, &palette)?;
        }
    }

    tracing::info!("Done.");
    Ok(())
}
