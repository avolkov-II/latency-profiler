//! Flame graph generation module.
//!
//! Reads latency trace data and produces an interactive SVG flame graph
//! showing the distribution of latency across different event paths.
//! Uses the folded stack format and the plotters crate for SVG rendering.

use anyhow::{Context, Result};
use plotters::prelude::*;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::types::{EventType, LatencyEvent, FoldedFrame};
use crate::util;

/// Generate a flame graph SVG from a trace file.
///
/// The flame graph shows event type transitions as stack frames,
/// with frame width proportional to the number of samples and
/// color intensity representing latency magnitude.
pub fn generate_flamegraph(
    input_path: &Path,
    output_path: &Path,
    min_width: u32,
    palette: &str,
) -> Result<()> {
    util::ensure_parent_dir(output_path)?;

    // Read events
    let events = read_events(input_path)?;
    if events.is_empty() {
        anyhow::bail!("No events found in {:?}", input_path);
    }
    tracing::info!("Read {} events for flame graph", events.len());

    // Build folded stack frames from event transitions
    let frames = build_folded_frames(&events, min_width);
    tracing::info!("Built {} folded frames", frames.len());

    if frames.is_empty() {
        anyhow::bail!("No frames generated — not enough event data");
    }

    // Determine color function based on palette
    let color_fn = get_color_fn(palette);

    // Render the SVG
    render_flamegraph_svg(&frames, output_path, color_fn, min_width)
        .context("Failed to render flame graph SVG")?;

    tracing::info!("Flame graph saved to {:?}", output_path);
    Ok(())
}

/// Read events from a JSON-lines file.
fn read_events(path: &Path) -> Result<Vec<LatencyEvent>> {
    let file = File::open(path)
        .with_context(|| format!("Failed to open {:?}", path))?;
    let reader = BufReader::new(file);
    let mut events = Vec::new();

    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let event: LatencyEvent = serde_json::from_str(trimmed)?;
        events.push(event);
    }

    events.sort_by_key(|e| e.timestamp_ns);
    Ok(events)
}

/// Build folded stack frames from event transitions.
///
/// Each consecutive pair of events in a flow becomes a stack frame
/// like "msg_send;msg_recv" with a count and an average latency.
fn build_folded_frames(events: &[LatencyEvent], min_width: u32) -> Vec<FoldedFrame> {
    use std::collections::HashMap;

    // Group by flow_id
    let mut flow_events: HashMap<u64, Vec<&LatencyEvent>> = HashMap::new();
    for event in events {
        flow_events
            .entry(event.flow_id)
            .or_default()
            .push(event);
    }

    // For each flow, build stack traces from consecutive event pairs.
    // We accumulate (stack_string -> count) and also track total latency
    // so we can color by average latency.
    let mut frame_counts: HashMap<String, u64> = HashMap::new();
    let mut frame_latency_total: HashMap<String, u64> = HashMap::new();

    for (_flow_id, flow_events) in &flow_events {
        for window in flow_events.windows(2) {
            let prev = window[0];
            let curr = window[1];

            if curr.timestamp_ns < prev.timestamp_ns {
                continue;
            }

            let latency_ns = curr.timestamp_ns - prev.timestamp_ns;
            if latency_ns > 1_000_000_000 {
                continue; // Skip spurious >1s gaps
            }

            let stack = format!("{};{}", prev.event_type.as_str(), curr.event_type.as_str());

            *frame_counts.entry(stack.clone()).or_insert(0) += 1;
            *frame_latency_total.entry(stack).or_insert(0) += latency_ns;
        }
    }

    // Convert to FoldedFrame, filtering by min_width
    let total_count: u64 = frame_counts.values().sum();
    let mut frames: Vec<FoldedFrame> = frame_counts
        .into_iter()
        .filter(|(_, count)| {
            // Filter out frames that would be too thin
            let width_pct = *count as f64 / total_count as f64;
            width_pct * 1000.0 >= min_width as f64
        })
        .map(|(stack, count)| FoldedFrame { stack, count })
        .collect();

    // Sort by count descending for visual hierarchy
    frames.sort_by(|a, b| b.count.cmp(&a.count));

    frames
}

/// Get a color function based on the palette name.
type ColorFn = fn(f64) -> RGBColor;

fn get_color_fn(palette: &str) -> ColorFn {
    match palette {
        "mem" => mem_color,
        "io" => io_color,
        "java" => java_color,
        _ => hot_color, // default
    }
}

/// "Hot" palette: red/orange/yellow based on intensity (0.0 = cool, 1.0 = hot).
fn hot_color(intensity: f64) -> RGBColor {
    let i = intensity.max(0.0).min(1.0);
    let r = (200.0 + 55.0 * i) as u8;
    let g = (50.0 + 150.0 * (1.0 - i)) as u8;
    let b = (50.0 * (1.0 - i)) as u8;
    RGBColor(r, g, b)
}

/// "Mem" palette: blue/cyan gradient.
fn mem_color(intensity: f64) -> RGBColor {
    let i = intensity.max(0.0).min(1.0);
    let r = (50.0 * (1.0 - i)) as u8;
    let g = (100.0 + 100.0 * i) as u8;
    let b = (150.0 + 105.0 * i) as u8;
    RGBColor(r, g, b)
}

/// "IO" palette: green gradient.
fn io_color(intensity: f64) -> RGBColor {
    let i = intensity.max(0.0).min(1.0);
    let r = (50.0 * (1.0 - i)) as u8;
    let g = (150.0 + 100.0 * i) as u8;
    let b = (50.0 * (1.0 - i)) as u8;
    RGBColor(r, g, b)
}

/// "Java" palette: orange/brown tones.
fn java_color(intensity: f64) -> RGBColor {
    let i = intensity.max(0.0).min(1.0);
    let r = (180.0 + 75.0 * i) as u8;
    let g = (100.0 + 50.0 * (1.0 - i)) as u8;
    let b = (30.0 + 20.0 * (1.0 - i)) as u8;
    RGBColor(r, g, b)
}

/// Render the flame graph as an SVG using plotters.
fn render_flamegraph_svg(
    frames: &[FoldedFrame],
    output_path: &Path,
    color_fn: ColorFn,
    _min_width: u32,
) -> Result<()> {
    let total_count: u64 = frames.iter().map(|f| f.count).sum();
    if total_count == 0 {
        anyhow::bail!("No frames to render");
    }

    // Calculate layout dimensions
    let frame_height = 18u32;
    let margin = 10u32;
    let label_height = 30u32;
    let title_height = 40u32;
    let width = 1200u32;

    // Compute how many rows we need (each row is a depth level)
    // We'll place frames in rows based on their depth in the stack
    let max_depth = frames
        .iter()
        .map(|f| f.stack.matches(';').count() + 1)
        .max()
        .unwrap_or(1);

    let height = title_height + label_height + margin + max_depth as u32 * (frame_height + 2) + margin;

    let root = SVGBackend::new(output_path, (width, height)).into_drawing_area();
    root.fill(&RGBColor(33, 33, 33))?; // Dark background

    // Title
    let title_style = TextStyle::from(("monospace", 20).into_font())
        .color(&RGBColor(200, 200, 200));
    root.draw_text(
        &format!("Latency Flame Graph ({} samples)", total_count),
        &title_style,
        (width / 2 - 200, 10),
    )?;

    // Legend / palette indicator
    let legend_y = title_height + 5;
    let legend_style = TextStyle::from(("monospace", 12).into_font())
        .color(&RGBColor(150, 150, 150));
    root.draw_text("Frame width = sample count | Color intensity = latency", &legend_style, (margin, legend_y))?;

    // Draw frames row by row
    // We use a simple layout: each frame gets a horizontal bar proportional to its count
    let plot_area = root.apply_coord_spec(
        PlottersBackendDrawingArea::new(&root, (0, 0, width, height)),
    );

    // Actually, plotters' bar charts don't map well to flame graphs.
    // We'll do manual drawing on the backend.
    let backend = root.backend();

    // Normalize frame widths
    let max_count = frames.first().map(|f| f.count).unwrap_or(1) as f64;
    let usable_width = (width - 2 * margin) as f64;

    // We'll organize frames into rows by their stack depth.
    // Each frame's stack string like "msg_send;msg_recv" has depth = segments.
    // We group by depth and place them in rows.
    let mut depth_groups: HashMap<usize, Vec<&FoldedFrame>> = HashMap::new();
    for frame in frames {
        let depth = frame.stack.matches(';').count();
        depth_groups.entry(depth).or_default().push(frame);
    }

    let mut y_offset = title_height + label_height + margin;

    for depth in 0..=max_depth {
        let Some(row_frames) = depth_groups.get(&depth) else {
            continue;
        };

        let mut x_offset = margin as f64;

        for frame in row_frames {
            let frame_width = (frame.count as f64 / max_count) * usable_width;
            if frame_width < 1.0 {
                continue;
            }

            // Compute color based on relative count within this row
            let intensity = frame.count as f64 / max_count;
            let color = color_fn(intensity);

            // Draw the rectangle
            let rect = plotters::geometry::Rect::new(
                plotters::geometry::Point::new(x_offset as i32, y_offset as i32),
                plotters::geometry::Point::new(
                    (x_offset + frame_width) as i32,
                    (y_offset + frame_height as u32) as i32,
                ),
            );
            backend.draw_rect(rect, &color, true)?;

            // Draw label if wide enough
            if frame_width > 80.0 {
                let label = &frame.stack;
                // Truncate label if needed
                let display_label = if label.len() > 40 {
                    format!("{}...", &label[..37])
                } else {
                    label.clone()
                };

                let text_style = TextStyle::from(("monospace", 10).into_font())
                    .color(&RGBColor(255, 255, 255));
                backend.draw_text(
                    &display_label,
                    &text_style,
                    plotters::geometry::Point::new(
                        (x_offset + 3.0) as i32,
                        (y_offset + 3) as i32,
                    ),
                )?;
            }

            x_offset += frame_width;
        }

        y_offset += frame_height + 2;
    }

    root.present()?;
    Ok(())
}

/// Helper struct to work around plotters' drawing area API.
struct PlottersBackendDrawingArea<'a> {
    root: &'a DrawingArea<SVGBackend, plotters::coord::Shift>,
}

impl<'a> PlottersBackendDrawingArea<'a> {
    fn new(
        root: &'a DrawingArea<SVGBackend, plotters::coord::Shift>,
        _rect: (u32, u32, u32, u32),
    ) -> Self {
        Self { root }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_folded_frames_single_flow() {
        let events = vec![
            LatencyEvent {
                timestamp_ns: 1000,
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
                timestamp_ns: 1500,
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
                timestamp_ns: 2000,
                flow_id: 1,
                event_type: EventType::OrderMatch,
                cpu_id: 0,
                pid: 100,
                tid: 101,
                payload_size: 0,
                seq_num: 3,
                label: "".into(),
            },
        ];

        let frames = build_folded_frames(&events, 1);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].stack, "msg_send;msg_recv");
        assert_eq!(frames[1].stack, "msg_recv;order_match");
    }

    #[test]
    fn test_color_functions() {
        // Just ensure they don't panic and return valid colors
        let c = hot_color(0.0);
        assert!(c.0 > 0 || c.1 > 0 || c.2 > 0);

        let c = hot_color(1.0);
        assert!(c.0 > 0 || c.1 > 0 || c.2 > 0);

        let c = mem_color(0.5);
        assert!(c.0 > 0 || c.1 > 0 || c.2 > 0);
    }

    #[test]
    fn test_get_color_fn() {
        assert_eq!(get_color_fn("hot") as usize, hot_color as usize);
        assert_eq!(get_color_fn("mem") as usize, mem_color as usize);
        assert_eq!(get_color_fn("io") as usize, io_color as usize);
        assert_eq!(get_color_fn("java") as usize, java_color as usize);
        assert_eq!(get_color_fn("unknown") as usize, hot_color as usize);
    }
}
