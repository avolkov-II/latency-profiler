#ifndef __LATENCY_TRACE_H
#define __LATENCY_TRACE_H

#define MAX_MSG_LEN 128
#define MAX_FLOW_ID 64
#define MAX_EVENTS_PER_RING 262144

/* Event types for tracing */
enum event_type {
    EVENT_MSG_SEND = 0,
    EVENT_MSG_RECV = 1,
    EVENT_QUEUE_ENQUEUE = 2,
    EVENT_QUEUE_DEQUEUE = 3,
    EVENT_ORDER_MATCH = 4,
    EVENT_ORDER_ROUTE = 5,
};

/* A single latency trace event recorded by eBPF */
struct latency_event {
    /* Monotonic kernel timestamp in nanoseconds */
    __u64 timestamp_ns;

    /* Unique flow identifier (hash of source/dest/seq) */
    __u64 flow_id;

    /* Event type from enum above */
    __u32 event_type;

    /* Thread/CPU that generated the event */
    __u32 cpu_id;
    __u32 pid;
    __u32 tid;

    /* Payload size in bytes (for message events) */
    __u32 payload_size;

    /* Sequence number within this flow */
    __u64 seq_num;

    /* Human-readable label (truncated) */
    char label[MAX_MSG_LEN];
};

/* Configuration passed from user-space to eBPF */
struct profiler_config {
    /* Bitmask of event types to trace */
    __u64 event_mask;

    /* Sample every Nth event (0 = sample all) */
    __u32 sample_rate;

    /* Minimum payload size to trace (bytes) */
    __u32 min_payload_size;

    /* Enable latency bucketing */
    __u8 enable_bucketing;

    /* Padding */
    __u8 __pad[7];
};

#endif /* __LATENCY_TRACE_H */
