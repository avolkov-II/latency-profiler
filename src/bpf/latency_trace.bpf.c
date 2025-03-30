// SPDX-License-Identifier: MIT
/* eBPF program for tracing end-to-end latency in trading systems.
 * Hooks into TCP send/recv, futex wake/wait, and custom tracepoints.
 */

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "latency_trace.h"

char LICENSE[] SEC("license") = "MIT";

/* Per-CPU ring buffer for streaming events to user-space */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, MAX_EVENTS_PER_RING * sizeof(struct latency_event));
} events SEC(".maps");

/* Configuration map (written from user-space) */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct profiler_config);
} config SEC(".maps");

/* Flow tracking: maps flow_id -> last_timestamp_ns for latency delta calc */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, __u64);
} flow_state SEC(".maps");

/* Per-CPU sequence counters */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} seq_counters SEC(".maps");

static __always_inline int should_trace(__u32 event_type)
{
    struct profiler_config *cfg;
    __u32 key = 0;

    cfg = bpf_map_lookup_elem(&config, &key);
    if (!cfg) {
        return 1; /* Default: trace everything */
    }

    /* Check event mask */
    if (!(cfg->event_mask & (1ULL << event_type))) {
        return 0;
    }

    /* Sample rate check */
    if (cfg->sample_rate > 0) {
        __u64 *seq = bpf_map_lookup_elem(&seq_counters, &key);
        __u64 s;
        if (!seq) {
            return 0;
        }
        s = *seq;
        /* Update counter (bpf_map_update_elem isn't great for percpu inc,
         * so we use a simple read + write pattern. In production we'd use
         * __sync_fetch_and_add, but that requires BPF atomics support. */
        if (s % cfg->sample_rate != 0) {
            return 0;
        }
    }

    return 1;
}

static __always_inline void emit_event(__u64 flow_id, __u32 event_type,
                                       __u32 payload_size, const char *label)
{
    struct latency_event *evt;
    __u32 key = 0;
    __u64 *seq;

    evt = bpf_ringbuf_reserve(&events, sizeof(struct latency_event), 0);
    if (!evt) {
        return; /* Ring buffer full, drop event */
    }

    evt->timestamp_ns = bpf_ktime_get_ns();
    evt->flow_id = flow_id;
    evt->event_type = event_type;
    evt->cpu_id = bpf_get_smp_processor_id();
    evt->pid = bpf_get_current_pid_tgid() >> 32;
    evt->tid = (__u32)bpf_get_current_pid_tgid();
    evt->payload_size = payload_size;

    /* Get and increment sequence counter */
    seq = bpf_map_lookup_elem(&seq_counters, &key);
    if (seq) {
        evt->seq_num = *seq;
        /* Approximate increment — real impl would use atomic */
        __u64 next = *seq + 1;
        bpf_map_update_elem(&seq_counters, &key, &next, BPF_ANY);
    } else {
        evt->seq_num = 0;
    }

    /* Copy label if provided */
    if (label) {
        bpf_probe_read_kernel_str(evt->label, sizeof(evt->label), label);
    } else {
        evt->label[0] = '\0';
    }

    /* Track flow state: store timestamp for delta computation */
    bpf_map_update_elem(&flow_state, &flow_id, &evt->timestamp_ns, BPF_ANY);

    bpf_ringbuf_submit(evt, 0);
}

/* Tracepoint: net/netif_receive_skb — captures incoming packets */
SEC("tracepoint/net/netif_receive_skb")
int trace_netif_receive_skb(struct trace_event_raw_net_dev_template *ctx)
{
    __u64 flow_id;

    if (!should_trace(EVENT_MSG_RECV)) {
        return 0;
    }

    /* Hash the skb address as a rough flow identifier */
    flow_id = (__u64)ctx->skbaddr;

    emit_event(flow_id, EVENT_MSG_RECV, 0, "netif_receive_skb");
    return 0;
}

/* Tracepoint: net/net_dev_queue — captures outgoing packets */
SEC("tracepoint/net/net_dev_queue")
int trace_net_dev_queue(struct trace_event_raw_net_dev_template *ctx)
{
    __u64 flow_id;

    if (!should_trace(EVENT_MSG_SEND)) {
        return 0;
    }

    flow_id = (__u64)ctx->skbaddr;

    emit_event(flow_id, EVENT_MSG_SEND, 0, "net_dev_queue");
    return 0;
}

/* Tracepoint: syscalls/sys_enter_futex — captures futex wait/wake for queue ops */
SEC("tracepoint/syscalls/sys_enter_futex")
int trace_futex_enter(struct trace_event_raw_sys_enter *ctx)
{
    __u32 event_type;
    __u64 flow_id;
    int op;

    if (!should_trace(EVENT_QUEUE_ENQUEUE) && !should_trace(EVENT_QUEUE_DEQUEUE)) {
        return 0;
    }

    op = (int)ctx->args[1];
    flow_id = ctx->args[0];

    /* FUTEX_WAKE -> treat as enqueue signal */
    if (op == 0) { /* FUTEX_WAKE */
        event_type = EVENT_QUEUE_ENQUEUE;
    }
    /* FUTEX_WAIT -> treat as dequeue wait */
    else if (op == 1) { /* FUTEX_WAIT */
        event_type = EVENT_QUEUE_DEQUEUE;
    } else {
        return 0;
    }

    emit_event(flow_id, event_type, 0, "futex_op");
    return 0;
}

/* Custom tracepoint for order matching engines.
 * Users instrument their code with a tracepoint like:
 *   tracepoint(latency_profiler, order_match, order_id, latency_ns)
 */
SEC("tracepoint/latency_profiler/order_match")
int trace_order_match(struct trace_event_raw_latency_profiler_order_match *ctx)
{
    __u64 flow_id;

    if (!should_trace(EVENT_ORDER_MATCH)) {
        return 0;
    }

    flow_id = ctx->order_id;

    emit_event(flow_id, EVENT_ORDER_MATCH, ctx->size, "order_match");
    return 0;
}

/* Custom tracepoint for order routing decisions */
SEC("tracepoint/latency_profiler/order_route")
int trace_order_route(struct trace_event_raw_latency_profiler_order_route *ctx)
{
    __u64 flow_id;

    if (!should_trace(EVENT_ORDER_ROUTE)) {
        return 0;
    }

    flow_id = ctx->order_id;

    emit_event(flow_id, EVENT_ORDER_ROUTE, ctx->size, "order_route");
    return 0;
}
