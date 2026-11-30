//! The probe's disk buffer: every poll result is appended here before it is sent, and removed
//! only when the core acknowledges it, so nothing is lost to a dropped connection, a core
//! restart or a probe restart.
//!
//! Layout: `meta.json` (next sequence number, acknowledged watermark, loss record) and segment
//! files `seg-<first seq>.jsonl`, one sample per line. Appends go to the newest segment; a
//! segment is deleted once every sample in it is acknowledged. When the buffer is over its cap,
//! the oldest segment is dropped and its unacknowledged samples are counted as lost, with the
//! time range they covered, so the loss is reported rather than silent.
//!
//! Data is flushed to the operating system on every append (a probe crash loses nothing) and
//! synced to disk at most once a second (a power cut loses at most the last second). A line cut
//! short by a crash is ignored and trimmed at the next start.

use super::protocol::{BufferReport, Sample, SeqRange};
use super::state::{create_private_dir, write_private};
use probeward_model::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// A day of samples at this size each is the default buffer estimate until real sizes are
/// measured.
const DEFAULT_SAMPLE_BYTES: u64 = 400;
/// A floor that keeps a mis-sized buffer useful; the configured maximum is normally far above it.
const MIN_CAP: u64 = 64 << 10;
const MAX_SEGMENT: u64 = 1 << 20;
const SYNC_EVERY: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Loss {
    pub count: u64,
    pub from: Option<Timestamp>,
    pub until: Option<Timestamp>,
}

impl Loss {
    fn add(&mut self, count: u64, from: Option<Timestamp>, until: Option<Timestamp>) {
        if count == 0 {
            return;
        }
        self.count += count;
        self.from = match (self.from, from) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.until = match (self.until, until) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Meta {
    next_seq: u64,
    acked_upto: u64,
    #[serde(default)]
    lost: Loss,
}

#[derive(Debug)]
struct Segment {
    path: PathBuf,
    first_seq: u64,
    last_seq: u64,
    bytes: u64,
    first_started: Option<Timestamp>,
    last_started: Option<Timestamp>,
}

pub struct Buffer {
    dir: PathBuf,
    configured_cap: u64,
    cap: u64,
    segments: VecDeque<Segment>,
    file: Option<File>,
    next_seq: u64,
    acked_upto: u64,
    acked_above: BTreeSet<u64>,
    lost: Loss,
    total_bytes: u64,
    avg_sample_bytes: f64,
    unsynced: bool,
    last_sync: Instant,
}

fn segment_name(first: u64) -> String {
    format!("seg-{first:020}.jsonl")
}

impl Buffer {
    /// Open (or create) the buffer in `dir`, never holding more than `cap_bytes`.
    pub fn open(dir: &Path, cap_bytes: u64) -> Result<Buffer, String> {
        create_private_dir(dir)?;
        let meta: Meta = match std::fs::read(dir.join("meta.json")) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| format!("{}: {e}", dir.join("meta.json").display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Meta {
                next_seq: 1,
                ..Meta::default()
            },
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        let mut names: Vec<(u64, PathBuf)> = std::fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let n = name.strip_prefix("seg-")?.strip_suffix(".jsonl")?;
                Some((n.parse().ok()?, e.path()))
            })
            .collect();
        names.sort();
        let mut b = Buffer {
            dir: dir.to_owned(),
            configured_cap: cap_bytes.max(MIN_CAP),
            cap: cap_bytes.max(MIN_CAP),
            segments: VecDeque::new(),
            file: None,
            next_seq: meta.next_seq.max(1),
            acked_upto: meta.acked_upto,
            acked_above: BTreeSet::new(),
            lost: meta.lost,
            total_bytes: 0,
            avg_sample_bytes: DEFAULT_SAMPLE_BYTES as f64,
            unsynced: false,
            last_sync: Instant::now(),
        };
        for (first, path) in names {
            let seg = scan_segment(&path, first)?;
            b.next_seq = b.next_seq.max(seg.last_seq + 1);
            if seg.last_seq <= b.acked_upto || seg.bytes == 0 {
                let _ = std::fs::remove_file(&seg.path);
                continue;
            }
            b.total_bytes += seg.bytes;
            b.segments.push_back(seg);
        }
        b.save_meta()?;
        Ok(b)
    }

    fn segment_limit(&self) -> u64 {
        (self.cap / 8).clamp(4096, MAX_SEGMENT)
    }

    /// Size the buffer for a day of the assigned load, but never above the configured cap.
    pub fn plan_for(&mut self, samples_per_day: u64) {
        let day = (samples_per_day as f64 * self.avg_sample_bytes) as u64;
        self.cap = day.clamp(MIN_CAP, self.configured_cap.max(MIN_CAP));
    }

    pub fn cap(&self) -> u64 {
        self.cap
    }

    /// Append a sample, giving it the next sequence number. Returns that number.
    pub fn append(&mut self, mut sample: Sample) -> Result<u64, String> {
        sample.seq = self.next_seq;
        let mut line = serde_json::to_vec(&sample).map_err(|e| e.to_string())?;
        line.push(b'\n');
        let len = line.len() as u64;
        let need_new = match self.segments.back() {
            None => true,
            Some(s) => self.file.is_none() || s.bytes + len > self.segment_limit(),
        };
        if need_new {
            self.sync_now();
            let path = self.dir.join(segment_name(sample.seq));
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            // On Windows the file inherits the state directory's access list.
            #[cfg(unix)]
            opts.mode(0o600);
            let f = opts
                .open(&path)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            self.file = Some(f);
            self.segments.push_back(Segment {
                path,
                first_seq: sample.seq,
                last_seq: sample.seq,
                bytes: 0,
                first_started: None,
                last_started: None,
            });
        }
        if let Some(f) = self.file.as_mut() {
            f.write_all(&line)
                .map_err(|e| format!("buffer write: {e}"))?;
            f.flush().map_err(|e| format!("buffer write: {e}"))?;
        }
        if let Some(seg) = self.segments.back_mut() {
            seg.bytes += len;
            seg.last_seq = sample.seq;
            seg.first_started.get_or_insert(sample.started);
            seg.last_started = Some(sample.started);
        }
        self.total_bytes += len;
        self.avg_sample_bytes = self.avg_sample_bytes * 0.99 + len as f64 * 0.01;
        self.next_seq += 1;
        self.unsynced = true;
        let seq = sample.seq;
        let dropped = self.enforce_cap();
        if self.last_sync.elapsed() >= SYNC_EVERY {
            self.sync_now();
        }
        // The newest segment holds the highest sequence number, so it need not be saved on
        // every append; a drop changes the loss record and the watermark, which must be.
        if dropped {
            self.save_meta()?;
        }
        Ok(seq)
    }

    /// Sync written data to disk if anything is pending.
    pub fn sync_now(&mut self) {
        if self.unsynced
            && let Some(f) = &self.file
        {
            let _ = f.sync_data();
        }
        self.unsynced = false;
        self.last_sync = Instant::now();
    }

    fn enforce_cap(&mut self) -> bool {
        let mut dropped = false;
        while self.total_bytes > self.cap && self.segments.len() > 1 {
            let Some(seg) = self.segments.pop_front() else {
                break;
            };
            let unacked = (seg.first_seq..=seg.last_seq)
                .filter(|s| *s > self.acked_upto && !self.acked_above.contains(s))
                .count() as u64;
            self.lost.add(unacked, seg.first_started, seg.last_started);
            tracing::warn!(
                lost = unacked,
                from = ?seg.first_started,
                until = ?seg.last_started,
                "the probe buffer is full; the oldest samples were dropped"
            );
            self.total_bytes = self.total_bytes.saturating_sub(seg.bytes);
            let _ = std::fs::remove_file(&seg.path);
            // Dropped samples are settled: nothing will ever acknowledge them.
            if seg.last_seq > self.acked_upto {
                self.acked_upto = seg.last_seq;
                self.acked_above = self.acked_above.split_off(&(seg.last_seq + 1));
            }
            dropped = true;
        }
        dropped
    }

    /// The core has these samples; forget them.
    pub fn ack(&mut self, ranges: &[SeqRange]) -> Result<(), String> {
        for r in ranges {
            let from = r.from.max(self.acked_upto + 1);
            if r.to < from {
                continue;
            }
            // Bounded by what was handed out, so a bad range cannot make this loop for ever.
            for s in from..=r.to.min(self.next_seq.saturating_sub(1)) {
                self.acked_above.insert(s);
            }
        }
        while self.acked_above.remove(&(self.acked_upto + 1)) {
            self.acked_upto += 1;
        }
        while let Some(seg) = self.segments.front() {
            let is_current = self.segments.len() == 1;
            if seg.last_seq > self.acked_upto {
                break;
            }
            if is_current {
                self.file = None;
            }
            self.total_bytes = self.total_bytes.saturating_sub(seg.bytes);
            let _ = std::fs::remove_file(&seg.path);
            self.segments.pop_front();
        }
        self.save_meta()
    }

    pub fn is_acked(&self, seq: u64) -> bool {
        seq <= self.acked_upto || self.acked_above.contains(&seq)
    }

    /// Up to `limit` unacknowledged samples with a sequence number above `after`, oldest first,
    /// skipping those `skip` says are already on their way.
    pub fn pending(
        &self,
        after: u64,
        limit: usize,
        skip: impl Fn(u64) -> bool,
    ) -> Result<Vec<Sample>, String> {
        let mut out = Vec::new();
        for seg in &self.segments {
            if seg.last_seq <= after {
                continue;
            }
            let f = File::open(&seg.path).map_err(|e| format!("{}: {e}", seg.path.display()))?;
            for line in BufReader::new(f).split(b'\n') {
                let line = line.map_err(|e| format!("{}: {e}", seg.path.display()))?;
                let Ok(s) = serde_json::from_slice::<Sample>(&line) else {
                    continue;
                };
                if s.seq <= after || self.is_acked(s.seq) || skip(s.seq) {
                    continue;
                }
                out.push(s);
                if out.len() >= limit {
                    return Ok(out);
                }
            }
        }
        Ok(out)
    }

    pub fn unacked(&self) -> u64 {
        self.next_seq
            .saturating_sub(1)
            .saturating_sub(self.acked_upto)
            .saturating_sub(self.acked_above.len() as u64)
    }

    pub fn report(&self) -> BufferReport {
        BufferReport {
            samples: self.unacked(),
            bytes: self.total_bytes,
            cap_bytes: self.cap,
            lost: self.lost.count,
            lost_from: self.lost.from,
            lost_until: self.lost.until,
        }
    }

    fn save_meta(&self) -> Result<(), String> {
        let meta = Meta {
            next_seq: self.next_seq,
            acked_upto: self.acked_upto,
            lost: self.lost.clone(),
        };
        let bytes = serde_json::to_vec(&meta).map_err(|e| e.to_string())?;
        write_private(&self.dir.join("meta.json"), &bytes)
    }
}

/// Read a segment's extent, trimming a last line cut short by a crash.
fn scan_segment(path: &Path, first: u64) -> Result<Segment, String> {
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut seg = Segment {
        path: path.to_owned(),
        first_seq: first,
        last_seq: first.saturating_sub(1),
        bytes: 0,
        first_started: None,
        last_started: None,
    };
    let mut good = 0usize;
    for line in data.split_inclusive(|b| *b == b'\n') {
        if line.last() != Some(&b'\n') {
            break;
        }
        match serde_json::from_slice::<Sample>(&line[..line.len() - 1]) {
            Ok(s) => {
                seg.last_seq = seg.last_seq.max(s.seq);
                seg.first_started.get_or_insert(s.started);
                seg.last_started = Some(s.started);
            }
            Err(_) => break,
        }
        good += line.len();
    }
    if good < data.len() {
        let f = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        f.set_len(good as u64)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    seg.bytes = good as u64;
    Ok(seg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use probeward_model::{ChannelValue, PollOutcome, SensorId};

    fn sample(i: i64) -> Sample {
        Sample {
            seq: 0,
            id: uuid::Uuid::now_v7(),
            sensor: SensorId(uuid::Uuid::from_u128(7)),
            poll: None,
            started: chrono::DateTime::from_timestamp(1_790_000_000 + i * 60, 0).expect("t"),
            finished: chrono::DateTime::from_timestamp(1_790_000_001 + i * 60, 0).expect("t"),
            outcome: PollOutcome::Ok {
                channels: vec![ChannelValue::new("response_time", i as f64)],
                verdict: None,
                message: None,
                descriptors: Box::default(),
                events: Box::default(),
            },
        }
    }

    /// The buffer directory must be private, which a fresh temporary directory is not.
    fn bdir(dir: &tempfile::TempDir) -> std::path::PathBuf {
        dir.path().join("buffer")
    }

    fn r(from: u64, to: u64) -> SeqRange {
        SeqRange { from, to }
    }

    #[test]
    fn samples_survive_a_restart_until_acknowledged() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("buffer");
        let mut b = Buffer::open(&path, 10 << 20).expect("open");
        let ids: Vec<_> = (0..5)
            .map(|i| {
                let s = sample(i);
                let id = s.id;
                b.append(s).expect("append");
                id
            })
            .collect();
        b.ack(&[r(1, 2)]).expect("ack");
        drop(b);
        let b = Buffer::open(&path, 10 << 20).expect("reopen");
        let left = b.pending(0, 100, |_| false).expect("pending");
        assert_eq!(
            left.iter().map(|s| s.seq).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
        // Identity and timestamps are exactly what was written.
        assert_eq!(left[0].id, ids[2]);
        assert_eq!(left[0].started, sample(2).started);
        assert_eq!(b.report().samples, 3);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    #[test]
    fn channel_descriptors_survive_the_buffer_and_older_lines_without_them_still_read() {
        use probeward_model::ChannelDescriptor;
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("buffer");
        let mut b = Buffer::open(&path, 10 << 20).expect("open");
        let mut s = sample(0);
        if let PollOutcome::Ok { descriptors, .. } = &mut s.outcome {
            *descriptors = Box::new([ChannelDescriptor::new("age", "Age", "seconds")]);
        }
        b.append(s).expect("append");
        drop(b);
        let b = Buffer::open(&path, 10 << 20).expect("reopen");
        let left = b.pending(0, 10, |_| false).expect("pending");
        match &left[0].outcome {
            PollOutcome::Ok { descriptors, .. } => {
                assert_eq!(descriptors.len(), 1);
                assert_eq!(
                    (descriptors[0].name.as_str(), descriptors[0].unit.as_str()),
                    ("Age", "s")
                );
            }
            other => panic!("{other:?}"),
        }
        // A result written before descriptors existed has no such member.
        let old = r#"{"result":"ok","channels":[{"key":"response_time","value":1.0}]}"#;
        match serde_json::from_str::<PollOutcome>(old).expect("old line") {
            PollOutcome::Ok { descriptors, .. } => assert!(descriptors.is_empty()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn sequence_numbers_keep_rising_across_restarts_even_when_everything_was_acknowledged() {
        let dir = tempfile::tempdir().expect("dir");
        let mut b = Buffer::open(&bdir(&dir), 10 << 20).expect("open");
        b.append(sample(0)).expect("append");
        b.ack(&[r(1, 1)]).expect("ack");
        drop(b);
        let mut b = Buffer::open(&bdir(&dir), 10 << 20).expect("reopen");
        assert_eq!(b.append(sample(1)).expect("append"), 2);
    }

    #[test]
    fn out_of_order_acks_advance_the_watermark_when_the_gap_closes() {
        let dir = tempfile::tempdir().expect("dir");
        let mut b = Buffer::open(&bdir(&dir), 10 << 20).expect("open");
        for i in 0..6 {
            b.append(sample(i)).expect("append");
        }
        b.ack(&[r(4, 4), r(6, 6)]).expect("ack");
        let left: Vec<u64> = b
            .pending(0, 100, |_| false)
            .expect("pending")
            .iter()
            .map(|s| s.seq)
            .collect();
        assert_eq!(left, vec![1, 2, 3, 5]);
        b.ack(&[r(1, 3), r(5, 5)]).expect("ack");
        assert_eq!(b.unacked(), 0);
        assert!(b.pending(0, 100, |_| false).expect("pending").is_empty());
        // Nothing left on disk but the metadata.
        let files = std::fs::read_dir(bdir(&dir)).expect("dir").count();
        assert_eq!(files, 1);
    }

    #[test]
    fn a_full_buffer_drops_the_oldest_samples_and_records_the_loss() {
        let dir = tempfile::tempdir().expect("dir");
        let mut b = Buffer::open(&bdir(&dir), MIN_CAP).expect("open");
        let n = 8000;
        for i in 0..n {
            b.append(sample(i)).expect("append");
        }
        let rep = b.report();
        assert!(rep.bytes <= MIN_CAP, "{rep:?}");
        assert!(rep.lost > 0);
        assert_eq!(
            rep.lost + rep.samples,
            n as u64,
            "every sample is kept or counted"
        );
        assert_eq!(rep.lost_from, Some(sample(0).started));
        assert!(rep.lost_until.expect("until") < sample(n - 1).started);
        // The newest are the ones kept.
        let kept = b.pending(0, usize::MAX, |_| false).expect("pending");
        assert_eq!(kept.last().map(|s| s.seq), Some(n as u64));
        assert_eq!(kept.len() as u64, rep.samples);
        // The loss record survives a restart.
        drop(b);
        let b = Buffer::open(&bdir(&dir), MIN_CAP).expect("reopen");
        assert_eq!(b.report().lost, rep.lost);
    }

    #[test]
    fn a_line_cut_short_by_a_crash_is_trimmed() {
        let dir = tempfile::tempdir().expect("dir");
        let mut b = Buffer::open(&bdir(&dir), 10 << 20).expect("open");
        b.append(sample(0)).expect("append");
        b.append(sample(1)).expect("append");
        drop(b);
        let seg = bdir(&dir).join(segment_name(1));
        let mut f = OpenOptions::new().append(true).open(&seg).expect("open");
        f.write_all(b"{\"seq\":3,\"id\":").expect("write");
        drop(f);
        let mut b = Buffer::open(&bdir(&dir), 10 << 20).expect("reopen");
        assert_eq!(b.pending(0, 10, |_| false).expect("pending").len(), 2);
        assert_eq!(b.append(sample(2)).expect("append"), 3);
        assert_eq!(b.pending(0, 10, |_| false).expect("pending").len(), 3);
    }

    #[test]
    fn the_cap_follows_a_day_of_assigned_load_within_the_configured_maximum() {
        let dir = tempfile::tempdir().expect("dir");
        let mut b = Buffer::open(&bdir(&dir), 64 << 20).expect("open");
        b.plan_for(100 * 1440);
        assert_eq!(b.cap(), 100 * 1440 * DEFAULT_SAMPLE_BYTES);
        b.plan_for(10_000 * 1440);
        assert_eq!(b.cap(), 64 << 20);
        b.plan_for(1);
        assert_eq!(b.cap(), MIN_CAP);
    }
}
