//! Core data types for the latency profiler.
//!
//! These types mirror the eBPF structs from `latency_trace.h` and add
//! user-space analysis structures.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Event types that can be traced by the eBPF probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum EventType {
    MsgSend = 0,
    MsgRecv = 1,
    QueueEnqueue = 2,
    QueueDequeue = 3,
    OrderMatch = 4,
    OrderRoute = 5,
}

impl EventType {
    /// Returns a human-readable label for this event type.
    pub fn as_str(&self) -> &'static str {
        match self {
            EventType::MsgSend => "msg_send",
            EventType::MsgRecv => "msg_recv",
            EventType::QueueEnqueue => "queue_enqueue",
            EventType::QueueDequeue => "queue_dequeue",
            EventType::OrderMatch => "order_match",
            EventType::OrderRoute => "order_route",
        }
    }

    /// Parse from integer (as received from eBPF).
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(EventType::MsgSend),
            1 => Some(EventType::MsgRecv),
            2 => Some(EventType::QueueEnqueue),
            3 => Some(EventType::QueueDequeue),
            4 => Some(EventType::OrderMatch),
            5 => Some(EventType::OrderRoute),
            _ => None,
        }
    }
}

/// A single latency event captured from the eBPF ring buffer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyEvent {
    /// Monotonic kernel timestamp in nanoseconds.
    pub timestamp_ns: u64,

    /// Flow identifier — events with the same flow_id belong to the same
    /// logical transaction or message flow.
    pub flow_id: u64,

    /// Event type discriminator.
    pub event_type: EventType,

    /// CPU core that processed this event.
    pub cpu_id: u32,

    /// Process ID.
    pub pid: u32,

    /// Thread ID.
    pub tid: u32,

    /// Payload size in bytes (0 if not applicable).
    pub payload_size: u32,

    /// Monotonically increasing sequence number within this flow.
    pub seq_num: u64,

    /// Optional human-readable label.
    pub label: String,
}

/// A computed latency measurement between two events in a flow.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencySample {
    /// The flow this sample belongs to.
    pub flow_id: u64,

    /// Start event type.
    pub start_type: EventType,

    /// End event type.
    pub end_type: EventType,

    /// Latency in nanoseconds.
    pub latency_ns: u64,

    /// Timestamp of the end event.
    pub end_timestamp_ns: u64,

    /// Sequence number at the end event.
    pub seq_num: u64,

    /// CPU where the end event was recorded.
    pub cpu_id: u32,

    /// PID at the end event.
    pub pid: u32,
}

/// Aggregated latency statistics for a flow or event pair.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyStats {
    /// Label describing this bucket (e.g. "msg_send -> msg_recv").
    pub label: String,

    /// Number of samples.
    pub count: u64,

    /// Minimum latency in nanoseconds.
    pub min_ns: u64,

    /// Maximum latency in nanoseconds.
    pub max_ns: u64,

    /// Mean latency in nanoseconds.
    pub mean_ns: f64,

    /// Standard deviation in nanoseconds.
    pub stddev_ns: f64,

    /// Requested percentiles (key = percentile, value = latency in ns).
    pub percentiles: HashMap<String, u64>,
}

/// The complete analysis report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    /// Total number of raw events processed.
    pub total_events: u64,

    /// Number of latency samples computed.
    pub total_samples: u64,

    /// Capture start timestamp (monotonic ns).
    pub start_time_ns: u64,

    /// Capture end timestamp (monotonic ns).
    pub end_time_ns: u64,

    /// Per-flow statistics.
    pub per_flow: HashMap<u64, LatencyStats>,

    /// Overall statistics across all flows.
    pub overall: LatencyStats,

    /// Event type pair statistics.
    pub per_event_pair: HashMap<String, LatencyStats>,
}

/// Configuration for the eBPF profiler, mirroring the C struct.
#[repr(C)]
pub struct ProfilerConfig {
    pub event_mask: u64,
    pub sample_rate: u32,
    pub min_payload_size: u32,
    pub enable_bucketing: u8,
    pub _pad: [u8; 7],
}

impl Default for ProfilerConfig {
    fn default() -> Self {
        Self {
            event_mask: 0x3f, // trace all events
            sample_rate: 1,
            min_payload_size: 0,
            enable_bucketing: 1,
            _pad: [0u8; 7],
        }
    }
}

/// A folded stack frame for flame graph generation.
/// Format: "func_name;func_name;..." -> count
#[derive(Debug, Clone)]
pub struct FoldedFrame {
    /// Semicolon-separated stack trace.
    pub stack: String,
    /// Number of occurrences.
    pub count: u64,
}
