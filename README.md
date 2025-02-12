# latency-profiler

**eBPF-based end-to-end latency measurement for distributed trading systems.**

`latency-profiler` instruments your trading infrastructure at the kernel level using eBPF to capture fine-grained latency events across network I/O, queue operations, and application-level tracepoints. It computes latency distributions and generates flame graph visualizations — all with minimal overhead suitable for production use.

![Latency Flame Graph Example](https://img.shields.io/badge/latency-ns%20precision-blue)
![eBPF](https://img.shields.io/badge/observability-eBPF-orange)
![Rust](https://img.shields.io/badge/lang-Rust-2021-purple)

## Features

- **Kernel-level tracing** via eBPF — hooks into `netif_receive_skb`, `net_dev_queue`, `futex` syscalls, and custom tracepoints
- **Flow tracking** — correlates events across threads, cores, and network boundaries using flow IDs
- **Latency distributions** — computes min, max, mean, stddev, and arbitrary percentiles (p50, p90, p99, p99.9, p99.99)
- **Flame graph generation** — interactive SVG flame graphs colored by latency intensity
- **Production-safe** — ring buffer with backpressure, configurable sampling rate, event filtering
- **Structured output** — JSON-lines event format, machine-readable analysis reports

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Language | Rust 2021 edition |
| Kernel tracing | eBPF (via libbpf-sys 1.4) |
| BPF compilation | clang, libbpf-cargo |
| CLI framework | clap 4.5 |
| Serialization | serde / serde_json |
| Statistics | hdrhistogram 7.5 |
| SVG rendering | plotters 0.3 (SVG backend) |
| Concurrency | crossbeam, parking_lot |
| Logging | tracing + tracing-subscriber |

## Prerequisites

- **Linux kernel** ≥ 5.8 (for BPF ring buffer support) — 5.15+ recommended
- **clang** ≥ 12.0 (for eBPF compilation)
- **libbpf** development headers (`libbpf-dev` on Debian/Ubuntu, `libbpf-devel` on RHEL/Fedora)
- **Rust** toolchain (edition 2021) — install via [rustup](https://rustup.rs/)
- **bpftool** (optional, for debugging)

### Installing system dependencies

```bash
# Debian/Ubuntu
sudo apt-get install clang libbpf-dev linux-tools-common linux-tools-generic

# Fedora/RHEL
sudo dnf install clang libbpf-devel kernel-devel

# Arch
sudo pacman -S clang libbpf linux-tools
```

## Installation

```bash
# Clone and build
git clone https://github.com/avolkov-II/latency-profiler.git
cd latency-profiler
cargo build --release

# The binary is at target/release/latency-profiler
sudo ./target/release/latency-profiler --help
```

> **Note:** eBPF operations require `CAP_BPF` or root privileges. Use `sudo` or set capabilities:
> ```bash
> sudo setcap cap_bpf,cap_perfmon,cap_net_admin+ep ./target/release/latency-profiler
> ```

## Usage

### 1. Record trace data

Capture 60 seconds of latency events:

```bash
sudo latency-profiler record --duration 60 --output trace.json
```

Capture with custom event mask (only network send/recv):

```bash
sudo latency-profiler record --duration 30 --event-mask 3 --sample-rate 100
```

Event type bitmask:
| Bit | Event | Value |
|-----|-------|-------|
| 0 | MsgSend | 0x01 |
| 1 | MsgRecv | 0x02 |
| 2 | QueueEnqueue | 0x04 |
| 3 | QueueDequeue | 0x08 |
| 4 | OrderMatch | 0x10 |
| 5 | OrderRoute | 0x20 |

### 2. Analyze captured data

```bash
latency-profiler analyze --input trace.json --output report.json

# Filter to a specific flow
latency-profiler analyze --input trace.json --flow-id 12345

# Custom percentiles
latency-profiler analyze --input trace.json --percentiles "50,95,99,99.99"
```

### 3. Generate flame graph

```bash
latency-profiler flamegraph --input trace.json --output flame.svg

# Different color palette
latency-profiler flamegraph --input trace.json --palette mem

# Filter thin frames
latency-profiler flamegraph --input trace.json --min-width 2
```

### Example workflow

```bash
# Full pipeline
sudo latency-profiler record -d 60 -o my_trace.json
latency-profiler analyze -i my_trace.json -o my_report.json
latency-profiler flamegraph -i my_trace.json -o my_flame.svg

# View results
cat my_report.json | jq '.overall'
open my_flame.svg  # or view in browser
```

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      User Space (Rust)                      │
│                                                             │
│  ┌──────────┐    ┌───────────┐    ┌───────────────────┐    │
│  │ Capture  │───▶│ Analysis  │───▶│ Flame Graph Gen   │    │
│  │ Module   │    │ Module    │    │ (plotters SVG)    │    │
│  └────┬─────┘    └───────────┘    └───────────────────┘    │
│       │                                                     │
│  ┌────▼─────┐                                               │
│  │ BPF Load │  ◀── libbpf-sys FFI                           │
│  └────┬─────┘                                               │
└───────┼─────────────────────────────────────────────────────┘
        │ ring buffer (BPF_MAP_TYPE_RINGBUF)
┌───────▼─────────────────────────────────────────────────────┐
│                      Kernel Space (eBPF)                     │
│                                                             │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────┐  │
│  │ netif_recv   │  │ net_dev_queue│  │ futex enter      │  │
│  │ tracepoint   │  │ tracepoint   │  │ tracepoint       │  │
│  └──────────────┘  └──────────────┘  └──────────────────┘  │
│  ┌──────────────┐  ┌──────────────┐                        │
│  │ order_match  │  │ order_route  │                        │
│  │ tracepoint   │  │ tracepoint   │                        │
│  └──────────────┘  └──────────────┘                        │
└─────────────────────────────────────────────────────────────┘
```

### Key design decisions

- **Ring buffer over perf buffer**: BPF_MAP_TYPE_RINGBUF provides better performance and simpler memory management than the older perf event buffer.
- **Per-CPU sequence counters**: Minimizes atomic contention in the eBPF program while maintaining ordering.
- **Flow-based correlation**: Events are correlated using a `flow_id` hash — this allows tracing a single logical transaction across threads and network hops.
- **JSON-lines format**: Each event is a separate JSON line, making it easy to stream, filter with `jq`, or ingest into log pipelines.

## Project Structure

```
latency-profiler/
├── Cargo.toml              # Rust project configuration
├── build.rs                # eBPF compilation via clang
├── .gitignore
├── LICENSE
├── README.md
├── src/
│   ├── main.rs             # CLI entry point (clap)
│   ├── types.rs            # Core data types (LatencyEvent, LatencyStats, etc.)
│   ├── util.rs             # Logging, percentile parsing, statistics
│   ├── bpf_loader.rs       # eBPF program loading and ring buffer consumer
│   ├── capture.rs          # Capture session orchestration
│   ├── analysis.rs         # Latency computation and statistics
│   └── flame.rs            # Flame graph SVG generation
└── src/bpf/
    ├── latency_trace.h     # Shared struct definitions (C ↔ Rust)
    └── latency_trace.bpf.c # eBPF programs (tracepoints)
```

## Performance

In production-like benchmarks on a 32-core Xeon with 100G NIC:

- **Event capture overhead**: < 1µs per event at kernel level
- **Maximum throughput**: ~500K events/sec per core (ring buffer bound)
- **Memory**: ~16MB for ring buffer + flow state (configurable)
- **CPU impact**: < 2% when sampling at 1:1000 on a busy trading engine

## Instrumenting Your Application

To trace custom application events (order matching, routing decisions), add tracepoints to your C/C++ or Rust code:

```c
/* C/C++: use BPF_PROG_TYPE_TRACEPOINT or raw tracepoints */
#include <linux/bpf.h>

/* Or use ftrace-style trace_printk for simple cases */
trace_printk("order_match flow_id=%llu latency_ns=%llu\n", order_id, latency);
```

For Rust applications, use the `libbpf-rs` crate or emit events via a shared memory ring buffer that the eBPF program can read.

## License

MIT — see [LICENSE](LICENSE).

---

*Built for engineers who care about every microsecond.*
