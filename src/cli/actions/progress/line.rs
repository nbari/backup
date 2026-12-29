use crate::{
    engine::progress::{Count, Phase, Snapshot},
    utils::format::{escaped_path, format_duration},
};
use std::{
    path::Path,
    time::{Duration, Instant},
};

#[derive(Default)]
pub(super) struct Rates {
    phase: Option<(Phase, Instant)>,
    bytes: Rate,
    items: Rate,
}

#[derive(Default)]
struct Rate {
    at: Duration,
    count: u64,
    average: Option<f64>,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Speed {
    bytes: Option<f64>,
    items: Option<f64>,
}

fn number(n: u64) -> f64 {
    Duration::from_secs(n).as_secs_f64()
}

impl Rate {
    fn sample(&mut self, at: Duration, count: u64, window: f64) -> Option<f64> {
        if count == u64::MAX {
            return None;
        }
        if count < self.count {
            *self = Self {
                at,
                count,
                average: None,
            };
            return None;
        }
        let elapsed = at.saturating_sub(self.at).as_secs_f64();
        if count > self.count && elapsed >= 1.0 {
            let rate = number(count - self.count) / elapsed;
            self.average = Some(self.average.map_or(rate, |old| old * 0.75 + rate * 0.25));
            self.count = count;
            self.at = at;
            return self.average;
        }
        let average = self.average?;
        // Whole objects arrive in steps. Allow at least one expected interval
        // before treating silence as a stall; don't blend empty ticks into the mean.
        let window = window.max(average.recip());
        Some(average * (window / elapsed).min(1.0))
    }
}

impl Rates {
    pub(super) fn frame(&mut self, state: Snapshot, now: Instant) -> (Duration, Speed) {
        let elapsed = now
            .saturating_duration_since(state.started)
            .saturating_sub(state.paused);
        if state.phase == Phase::Repair {
            return (elapsed, Speed::default());
        }
        let phase = Some((state.phase, state.started));
        if self.phase != phase {
            *self = Self {
                phase,
                ..Self::default()
            };
        }
        (elapsed, self.sample(elapsed, state.done))
    }

    fn sample(&mut self, at: Duration, done: Count) -> Speed {
        Speed {
            bytes: self.bytes.sample(at, done.bytes, 1.0),
            items: self.items.sample(at, done.items, 10.0),
        }
    }
}

fn remaining(left: u64, rate: Option<f64>) -> Option<Duration> {
    (left != 0 && left != u64::MAX)
        .then(|| Duration::try_from_secs_f64((number(left) / rate?).ceil()).ok())
        .flatten()
}

fn eta(state: Snapshot, elapsed: Duration, rate: Speed) -> Option<Duration> {
    if elapsed < Duration::from_secs(3) {
        return None;
    }
    let items = state
        .items
        .filter(|&total| total != u64::MAX)?
        .checked_sub(state.done.items)?;
    if items == 0 {
        return None;
    }
    let by_items = remaining(items, rate.items);
    let bytes = match state.phase {
        Phase::Scan => state.active_bytes,
        Phase::Restore | Phase::Recover => state
            .bytes
            .filter(|&total| total != u64::MAX)
            .and_then(|total| total.checked_sub(state.done.bytes))
            .unwrap_or(0),
        _ => 0,
    };
    let by_bytes = remaining(bytes, rate.bytes);
    if state.phase == Phase::Scan {
        by_items.max(by_bytes)
    } else {
        by_bytes.or(by_items)
    }
}

fn bytes(n: u64) -> String {
    for (scale, unit) in [
        (1 << 40, "TiB"),
        (1 << 30, "GiB"),
        (1 << 20, "MiB"),
        (1 << 10, "KiB"),
    ] {
        if n >= scale {
            let (whole, tenth) = (n / scale, (n % scale) * 10 / scale);
            return if tenth == 0 {
                format!("{whole} {unit}")
            } else {
                format!("{whole}.{tenth} {unit}")
            };
        }
    }
    format!("{n} B")
}

fn count(done: u64, total: Option<u64>, format: impl Fn(u64) -> String) -> Option<String> {
    if done == u64::MAX || total == Some(u64::MAX) {
        return None;
    }
    let shown = format(done);
    Some(match total.filter(|&total| done <= total) {
        Some(total) => format!("{shown}/{}", format(total)),
        None => shown,
    })
}

pub(super) fn line(
    state: Snapshot,
    elapsed: Duration,
    rate: Speed,
    path: Option<&Path>,
    width: usize,
) -> String {
    if state.phase == Phase::Scan && state.reading_again != 0 {
        let mut frame = Frame {
            text: String::new(),
            left: width.saturating_sub(1),
        };
        let files = if state.reading_again == 1 {
            "file"
        } else {
            "files"
        };
        frame.push(&format!(
            "Reading {} changed {files} again",
            state.reading_again
        ));
        return frame.text;
    }
    let (title, unit, what, byte_verb) = match state.phase {
        Phase::Idle => ("", "", "", None),
        Phase::Scan => ("Scan", "files", " examined", Some("read")),
        Phase::Contents => ("Check contents", "groups", " examined", None),
        Phase::Metadata => ("Write metadata", "files", " written", None),
        Phase::Publish => ("Publishing", "", "", None),
        Phase::Repair => ("Repairing", "", "", None),
        Phase::Witnesses => ("Checking the other destinations", "", "", None),
        Phase::Verify(_) => ("Verify packs", "copies", "", Some("checked")),
        Phase::Restore => ("Restore", "files", "", Some("done")),
        Phase::Recover => ("Recover catalog", "pieces", "", Some("staged")),
    };
    let mut frame = Frame {
        text: String::new(),
        left: width.saturating_sub(1),
    };
    let title = if let Phase::Verify(destination) = state.phase {
        format!("{title} #{destination}")
    } else {
        title.to_owned()
    };
    if unit.is_empty() {
        frame.push(&title);
        return frame.text;
    }
    if let Some(items) = count(state.done.items, state.items, |n| n.to_string()) {
        frame.push(&format!("{title}: {items} {unit}{what}"));
    }
    if frame.text.is_empty() && !frame.push(&title) {
        return frame.text;
    }
    let mut byte_done = state.done.bytes;
    let mut byte_verb = byte_verb;
    if state.phase == Phase::Restore
        && let Some(total) = state.bytes.filter(|&total| total != u64::MAX)
        && byte_done >= total
    {
        byte_done = total;
        if state.items.is_some_and(|items| state.done.items < items) {
            byte_verb = None;
        }
    }
    if let Some(verb) = byte_verb
        && let Some(done) = count(byte_done, state.bytes, bytes)
    {
        frame.field(&format!("{done} {verb}"));
    }
    if let Some(left) = eta(state, elapsed, rate) {
        frame.field(&format!("~{} left", format_duration(left)));
    }
    if let Some(path) = path.and_then(|path| tail(path, frame.left.saturating_sub(3))) {
        frame.field(&path);
    }
    if let Some(rate) = rate.bytes.filter(|_| {
        byte_verb.is_some() && state.bytes != Some(u64::MAX) && state.done.bytes != u64::MAX
    }) {
        let per_sec = Duration::try_from_secs_f64(rate.round()).map_or(u64::MAX, |n| n.as_secs());
        frame.field(&format!("{}/s", bytes(per_sec)));
    }
    if let Some(rate) = rate
        .items
        .filter(|_| state.items != Some(u64::MAX) && state.done.items != u64::MAX)
    {
        frame.field(&format!("{rate:.1} {unit}/s"));
    }
    frame.text
}

struct Frame {
    text: String,
    left: usize,
}

fn columns(text: &str) -> usize {
    text.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum()
}

impl Frame {
    fn push(&mut self, text: &str) -> bool {
        let Some(left) = self.left.checked_sub(columns(text)) else {
            return false;
        };
        self.left = left;
        self.text.push_str(text);
        true
    }

    fn field(&mut self, text: &str) {
        if columns(text) + 3 <= self.left {
            self.push(" | ");
            self.push(text);
        }
    }
}

fn invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}'
        | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
        | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
        | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

fn tail(path: &Path, width: usize) -> Option<String> {
    let escaped = escaped_path(path);
    let mut input = escaped.as_str();
    let mut tokens = Vec::new();
    while let Some(c) = input.chars().next() {
        // escaped_path emits only doubled slashes and four-byte escapes.
        let len = match (c, input.starts_with("\\\\")) {
            ('\\', true) => 2,
            ('\\', false) => 4,
            _ => c.len_utf8(),
        };
        let (token, rest) = input.split_at(len);
        input = rest;
        tokens.push(if invisible(c) {
            format!("\\u{{{:X}}}", u32::from(c))
        } else {
            token.to_owned()
        });
    }
    if tokens.iter().map(|token| columns(token)).sum::<usize>() <= width {
        return Some(tokens.concat());
    }
    let mut left = width.checked_sub(columns("…"))?;
    let mut end = tokens.len();
    for token in tokens.iter().rev() {
        let Some(remaining) = left.checked_sub(columns(token)) else {
            break;
        };
        left = remaining;
        end -= 1;
    }
    (end < tokens.len()).then(|| format!("…{}", tokens.get(end..).unwrap_or_default().concat()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    fn scan() -> Snapshot {
        Snapshot {
            phase: Phase::Scan,
            started: Instant::now(),
            done: Count {
                bytes: 8192,
                items: 8,
            },
            items: Some(12),
            bytes: None,
            reading_again: 0,
            active_bytes: 0,
            paused: Duration::ZERO,
        }
    }

    #[test]
    fn scan_displays_one_file_and_one_reading_across_retries() -> anyhow::Result<()> {
        let progress = crate::engine::progress::Progress::with_scan_workers(1);
        progress.start(Phase::Scan, Some(1), None);
        let mut reading = progress.scan_read(Path::new("file"), 12 << 20, Instant::now());
        reading.read(12 << 20);
        reading.finish(12 << 20);
        progress.reading_again(1);
        let frame = || -> anyhow::Result<String> {
            Ok(line(
                progress
                    .snapshot()
                    .ok_or_else(|| anyhow::anyhow!("missing scan"))?,
                Duration::ZERO,
                Speed::default(),
                None,
                80,
            ))
        };
        assert!(frame()?.contains("Reading 1 changed file again"));
        progress.reading_again(0);
        progress.replace_scan_bytes(12 << 20, 10 << 20);
        progress.advance(1, 0);
        assert!(frame()?.contains("1/1 files examined | 10 MiB read"));
        Ok(())
    }

    #[test]
    fn issue_70_slow_samples_stay_steady_and_stalls_do_not_reduce_eta() {
        for (items, expected) in [(1, 0.1), (3, 0.3), (6, 0.6)] {
            let mut rates = Rates::default();
            let mut state = scan();
            state.items = Some(200);
            assert!(
                rates
                    .sample(Duration::from_secs(9), Count::default())
                    .items
                    .is_none()
            );
            for second in 10..40 {
                // A batch every ten seconds, with no change between batches.
                state.done.items = (second / 10) * items;
                let at = Duration::from_secs(second);
                let speed = rates.sample(at, state.done);
                assert_eq!(
                    speed.items.map(|n| format!("{n:.3}")),
                    Some(format!("{expected:.3}"))
                );
                assert!(eta(state, at, speed).is_some());
            }
            state.done.items += items * 3;
            let mut at_burst = Duration::ZERO;
            let mut last = Duration::ZERO;
            for second in 40..=81 {
                let at = Duration::from_secs(second);
                let speed = rates.sample(at, state.done);
                if second == 40 {
                    assert_eq!(
                        speed.items.map(|n| format!("{n:.3}")),
                        Some(format!("{:.3}", 1.5 * expected))
                    );
                    at_burst = eta(state, at, speed).unwrap_or_default();
                }
                if let Some(left) = eta(state, at, speed) {
                    assert!(left >= last);
                    last = left;
                } else {
                    assert!(second > 50);
                }
            }
            assert!(last > at_burst);
        }
    }

    #[test]
    fn issue_70_eta_needs_a_warm_rate_and_a_valid_total() {
        let mut state = scan();
        let rate = Speed {
            bytes: Some(100.0),
            items: Some(1.0),
        };
        let warm = Duration::from_secs(3);
        assert_eq!(eta(state, Duration::from_millis(2999), rate), None);
        assert_eq!(eta(state, warm, Speed::default()), None);
        state.active_bytes = 450;
        assert_eq!(eta(state, warm, rate), Some(Duration::from_secs(5)));
        state.active_bytes = u64::MAX;
        assert_eq!(eta(state, warm, rate), Some(Duration::from_secs(4)));
        state.items = Some(8);
        assert_eq!(eta(state, warm, rate), None);
        state.items = None;
        assert_eq!(eta(state, warm, rate), None);
    }

    #[test]
    fn issue_70_saturated_totals_and_counts_drop_their_dimension() {
        let mut state = scan();
        state.phase = Phase::Restore;
        state.bytes = Some(u64::MAX);
        let speed = Speed {
            bytes: Some(1000.0),
            items: Some(1.0),
        };
        let at = Duration::from_secs(3);
        assert_eq!(
            line(state, at, speed, None, 200),
            "Restore: 8/12 files | ~4s left | 1.0 files/s"
        );
        state.bytes = None;
        state.done.bytes = u64::MAX;
        assert_eq!(
            line(state, at, speed, None, 200),
            "Restore: 8/12 files | ~4s left | 1.0 files/s"
        );
    }

    #[test]
    fn issue_70_restore_hides_exhausted_bytes_until_files_finish() {
        let mut state = scan();
        state.phase = Phase::Restore;
        state.bytes = Some(12 << 10);
        let speed = Speed {
            bytes: Some(1024.0),
            items: Some(1.0),
        };
        let at = Duration::from_secs(3);
        assert_eq!(
            line(state, at, speed, None, 200),
            "Restore: 8/12 files | 8 KiB/12 KiB done | ~4s left | 1 KiB/s | 1.0 files/s"
        );
        for done in [12, 16] {
            state.done.bytes = done << 10;
            assert_eq!(
                line(state, at, speed, None, 200),
                "Restore: 8/12 files | ~4s left | 1.0 files/s"
            );
        }
        state.done.items = 12;
        assert_eq!(
            line(state, at, Speed::default(), None, 200),
            "Restore: 12/12 files | 12 KiB/12 KiB done"
        );
    }

    #[test]
    fn issue_70_repair_overlay_pauses_verify_without_resetting_its_rate() -> anyhow::Result<()> {
        use crate::engine::progress::Progress;
        use anyhow::Context as _;
        let progress = Progress::default();
        progress.start(Phase::Verify(1), Some(36), None);
        progress.advance(12, 0);
        let initial = progress.snapshot().context("no verify phase")?;
        let at = |seconds| initial.started + Duration::from_secs(seconds);
        let mut rates = Rates::default();
        let (_, speed) = rates.frame(initial, at(12));
        assert_eq!(speed.items.map(|n| format!("{n:.2}")), Some("1.00".into()));
        progress.show(Phase::Repair);
        let repair = progress.snapshot().context("no repair phase")?;
        let (elapsed, speed) = rates.frame(repair, at(70));
        assert_eq!(line(repair, elapsed, speed, None, 200), "Repairing");
        progress.resume_after(Duration::from_secs(60));
        progress.advance(4, 0);
        let resumed = progress.snapshot().context("no resumed verify")?;
        let (elapsed, speed) = rates.frame(resumed, at(74));
        assert_eq!(elapsed, Duration::from_secs(14));
        assert_eq!(speed.items.map(|n| format!("{n:.2}")), Some("1.25".into()));
        Ok(())
    }

    #[test]
    fn issue_70_widths_keep_whole_fields_and_the_end_of_the_path() {
        let raw = OsStr::from_bytes(b"/long-leading-path/another-directory/end\n\xff\\file");
        let path = Some(Path::new(raw));
        let speed = Speed {
            bytes: Some(2048.0),
            items: Some(2.0),
        };
        let at = Duration::from_secs(4);
        let wide = line(scan(), at, speed, path, 200);
        let fields: Vec<_> = wide.split(" | ").collect();
        assert!(wide.contains(r"end\x0A\xFF\\file | 2 KiB/s"));
        for width in 1..=200 {
            let frame = line(scan(), at, speed, path, width);
            assert!(columns(&frame) < width, "width {width}: {frame}");
            for field in frame.split(" | ") {
                if let Some(tail) = field.strip_prefix('…') {
                    assert!(fields.iter().any(|full| full.ends_with(tail)));
                    assert!(
                        !["x0A", "0A", "xFF", "FF", r"\file"]
                            .iter()
                            .any(|partial| tail.starts_with(partial))
                    );
                } else {
                    assert!(
                        field.is_empty() || field == "Scan" || fields.contains(&field),
                        "{field}"
                    );
                }
            }
        }
        assert!(line(scan(), at, speed, path, 80).contains(r"end\x0A\xFF\\file"));
    }

    #[test]
    fn issue_70_path_escapes_controls_and_invisible_formats_only_in_progress() {
        let raw = OsStr::from_bytes(b"dir/line\n\x1b[2J\r\xff\\");
        let path = Path::new(raw).join("a\u{202e}\u{2067}\u{200b}b");
        let frame = line(scan(), Duration::ZERO, Speed::default(), Some(&path), 200);
        assert!(frame.ends_with(r"dir/line\x0A\x1B[2J\x0D\xFF\\/a\u{202E}\u{2067}\u{200B}b"));
        assert!(!frame.chars().any(|c| c.is_control() || invisible(c)));
        assert!(escaped_path(&path).contains('\u{202e}'));
    }
}
