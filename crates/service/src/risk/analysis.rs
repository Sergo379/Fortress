use std::collections::VecDeque;
use std::mem::size_of;
use std::path::Path;

use fortress_core::FileVersion;
use serde::Serialize;

use super::content::{BUDGET_LIMIT, Report};
use super::model::ContentSignal;

pub(super) const PATH_BYTES: usize = 1024;
const CAPACITY: usize = 8;
pub(super) const LIFETIME: u64 = 10_000;
pub(super) const INTERVAL: u64 = 1_500;
const ATTEMPTS: u8 = 3;

pub(super) struct Candidate {
    pub path: Box<str>,
    pub fingerprint: u64,
    pub version: Option<(FileVersion, u64)>,
    pub tick: u64,
    pub onset: i64,
    priority: bool,
    attempts: u8,
    ready: u64,
    retry_reason: Option<&'static str>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(path: u64, change: i64, tick: u64, priority: bool) -> Candidate {
        Candidate::new(
            "fixture.bin",
            path,
            Some((
                FileVersion {
                    file_id: 7,
                    creation_token: 1,
                    change_token: change,
                },
                96,
            )),
            tick,
            100,
            priority,
        )
    }

    fn report(code: &'static str) -> Report {
        Report::missing(code, Path::new("fixture.bin"))
    }

    #[test]
    fn budget_failure_preserves_observation_and_recovers_without_another_event() {
        let mut analysis = Analysis::default();
        analysis.invalidate(1, Some(candidate(1, 1, 0, true)), 0);
        assert!(analysis.request(true, 0));
        let first = analysis.take(0, 80).unwrap();
        let version = first.version;
        let stop = crate::Stop::new().unwrap();
        let expired_budget = super::super::content::inspect(super::super::content::Sample {
            root: Path::new("."),
            relative: Path::new("fixture.bin"),
            limit: 96,
            until: std::time::Instant::now(),
            stop: &stop,
            previous: None,
            expected: version,
        });
        assert_eq!(expired_budget.code, BUDGET_LIMIT);
        analysis.finish(first, expired_budget, 35);
        assert_eq!(analysis.status(35).state, "deferred");
        assert!(analysis.signal().is_none());
        assert_eq!(analysis.status(35).next_retry_ms, Some(INTERVAL));
        assert!(!analysis.request(false, 1534));
        assert!(analysis.request(false, 1535));
        let next = analysis.take(1535, 250).unwrap();
        assert_eq!(next.version, version);
        assert_eq!(next.onset, 80);
        let zeros = [0; 96];
        let baseline = [42; 96];
        analysis.finish(
            next,
            super::super::content::analyze("unknown", &zeros, true, Some(&baseline)),
            1540,
        );
        analysis.advance(1540);
        assert_eq!(analysis.signal(), Some(ContentSignal::VerifiedZeroFill));
        assert_eq!(analysis.status(1540).state, "idle");
        assert_eq!(analysis.counters.budget_limits, 1);
        assert_eq!(analysis.counters.retry_completed, 1);
    }

    #[test]
    fn repeated_budget_failure_stops_with_an_explicit_incomplete_result() {
        let mut analysis = Analysis::default();
        analysis.invalidate(1, Some(candidate(1, 1, 0, true)), 0);
        for tick in [0, 1500, 3000] {
            assert!(analysis.request(tick == 0, tick));
            let next = analysis.take(tick, 0).unwrap();
            analysis.finish(next, report(BUDGET_LIMIT), tick);
        }
        assert_eq!(analysis.counters.retry_attempts, 2);
        assert_eq!(analysis.counters.exhausted, 1);
        assert_eq!(
            analysis.status(3000).last_reason,
            Some("CONTENT_RETRIES_EXHAUSTED")
        );
        assert_eq!(analysis.status(3000).state, "incomplete");
        assert!(!analysis.request(true, 6000));
        assert!(analysis.signal().is_none());
    }

    #[test]
    fn overload_preserves_bounded_priority_work_and_recovers_after_draining() {
        let mut analysis = Analysis::default();
        analysis.invalidate(0, Some(candidate(0, 1, 0, true)), 0);
        assert!(analysis.request(true, 0));
        let first = analysis.take(0, 0).unwrap();
        analysis.finish(first, report("CONTENT_READ_BUSY"), 0);
        for path in 1..=2000 {
            analysis.invalidate(path, Some(candidate(path, 1, path, path % 2 == 0)), path);
        }
        assert_eq!(analysis.counters.high_water, CAPACITY);
        assert_eq!(analysis.counters.overflow, 1993);
        assert_eq!(analysis.status(2000).state, "incomplete");
        assert_eq!(analysis.status(2000).retry_pending, 1);
        let first = analysis.take(2000, 0).unwrap();
        assert_eq!(first.fingerprint, 0);
        analysis.finish(first, report("CONTENT_PREFIX_MATCH"), 2000);
        analysis.advance(12_000);
        assert_eq!(analysis.counters.expired, 7);
        assert!(!analysis.has_pending());
        analysis.invalidate(2001, Some(candidate(2001, 1, 12_001, true)), 12_001);
        assert!(analysis.request(true, 12_001));
        assert_eq!(analysis.take(12_001, 0).unwrap().fingerprint, 2001);
    }

    #[test]
    fn pending_or_published_evidence_is_invalidated_by_changes_and_gaps() {
        let mut analysis = Analysis::default();
        analysis.invalidate(1, Some(candidate(1, 1, 0, true)), 0);
        let first = analysis.take(0, 0).unwrap();
        analysis.finish(first, report(BUDGET_LIMIT), 0);
        analysis.invalidate(1, Some(candidate(1, 1, 300, true)), 300);
        assert_eq!(analysis.status(300).retry_pending, 1);
        analysis.invalidate(1, Some(candidate(1, 2, 450, true)), 450);
        assert_eq!(analysis.status(450).retry_pending, 0);
        let second = analysis.take(450, 0).unwrap();
        analysis.finish(
            second,
            super::super::content::analyze("pdf", b"bad", true, Some(b"%PDF-1.7")),
            460,
        );
        assert_eq!(analysis.signal(), Some(ContentSignal::Prefix(10_000)));
        analysis.invalidate(1, None, 500);
        assert!(analysis.signal().is_none());
        analysis.invalidate(2, Some(candidate(2, 1, 600, true)), 600);
        analysis.invalidate_all(650);
        assert_eq!(
            analysis.status(650).last_reason,
            Some("CONTENT_OBSERVATION_GAP")
        );
        assert!(analysis.take(650, 0).is_none());
    }

    #[test]
    fn permission_and_missing_version_are_terminal_without_a_content_score() {
        let mut analysis = Analysis::default();
        for (fingerprint, code) in [
            (1, "CONTENT_READ_DENIED"),
            (2, "CONTENT_OBSERVED_VERSION_UNAVAILABLE"),
            (3, "CONTENT_FORMAT_UNDETERMINED"),
        ] {
            analysis.invalidate(fingerprint, Some(candidate(fingerprint, 1, 0, true)), 0);
            let next = analysis.take(0, 0).unwrap();
            analysis.finish(next, report(code), 0);
            assert_eq!(analysis.status(0).last_reason, Some(code));
            assert!(analysis.signal().is_none());
        }
        assert_eq!(analysis.counters.unavailable, 3);
        assert_eq!(analysis.counters.retry_attempts, 0);
        assert!(!analysis.has_pending());
    }
}

impl Candidate {
    pub fn new(
        path: &str,
        fingerprint: u64,
        version: Option<(FileVersion, u64)>,
        tick: u64,
        utc: i64,
        priority: bool,
    ) -> Self {
        Self {
            path: path.into(),
            fingerprint,
            version,
            tick,
            onset: utc,
            priority,
            attempts: 0,
            ready: tick,
            retry_reason: None,
        }
    }
}

struct Evidence {
    fingerprint: u64,
    version: Option<(FileVersion, u64)>,
    observed: u64,
    report: Report,
}

#[derive(Default, Clone, Copy, Serialize)]
pub(super) struct Counters {
    pub high_water: usize,
    pub retry_attempts: u64,
    pub retry_completed: u64,
    pub budget_limits: u64,
    pub exhausted: u64,
    pub expired: u64,
    pub overflow: u64,
    pub unavailable: u64,
    pub superseded: u64,
    pub maximum_retry_delay_ms: u64,
}

#[derive(Serialize)]
pub(super) struct Status {
    pub state: &'static str,
    pub pending: usize,
    pub retry_pending: usize,
    pub next_retry_ms: Option<u64>,
    pub last_reason: Option<&'static str>,
    pub incomplete: bool,
    pub counters: Counters,
}

impl Status {
    pub fn unresolved(&self) -> bool {
        self.pending != 0 || self.incomplete
    }
}

#[derive(Default)]
pub(super) struct Analysis {
    queue: VecDeque<Candidate>,
    evidence: VecDeque<Evidence>,
    requested: bool,
    failure: Option<(&'static str, u64)>,
    pub next_pass: u64,
    pub counters: Counters,
}

impl Analysis {
    pub fn memory_bound() -> usize {
        CAPACITY * (size_of::<Candidate>() + size_of::<Evidence>() + PATH_BYTES)
    }

    pub fn active(&self) -> bool {
        !self.queue.is_empty() || self.failure.is_some()
    }

    pub fn has_pending(&self) -> bool {
        !self.queue.is_empty()
    }

    pub fn invalidate(&mut self, fingerprint: u64, incoming: Option<Candidate>, now: u64) {
        let version = incoming.as_ref().and_then(|candidate| candidate.version);
        let same = |previous| version.is_some() && version == previous;
        let mut duplicate = false;
        let before = self.queue.len();
        self.queue.retain(|candidate| {
            if candidate.fingerprint != fingerprint {
                return true;
            }
            duplicate = same(candidate.version);
            duplicate
        });
        if self.queue.len() != before {
            self.counters.superseded += 1;
            self.note("CONTENT_EVENT_SUPERSEDED", now);
        }
        self.evidence
            .retain(|entry| entry.fingerprint != fingerprint || same(entry.version));
        if let Some(candidate) = incoming.filter(|_| !duplicate) {
            if self.queue.len() == CAPACITY {
                // Preserve waiting retries and stronger observations first.
                let weakest = self
                    .queue
                    .iter()
                    .position(|item| item.attempts == 0 && !item.priority);
                self.counters.overflow += 1;
                self.note("CONTENT_QUEUE_SATURATED", now);
                if let Some(index) = weakest {
                    self.queue.remove(index);
                } else {
                    return;
                }
            }
            self.queue.push_back(candidate);
            self.counters.high_water = self.counters.high_water.max(self.queue.len());
        }
    }

    pub fn advance(&mut self, now: u64) {
        let before = self.queue.len();
        self.queue
            .retain(|candidate| now.saturating_sub(candidate.tick) < LIFETIME);
        let expired = before - self.queue.len();
        if expired != 0 && self.requested {
            self.counters.expired += expired as u64;
            self.note("CONTENT_ANALYSIS_EXPIRED", now);
        }
        if self.queue.is_empty() {
            self.requested = false;
        }
        self.evidence
            .retain(|entry| now.saturating_sub(entry.observed) < LIFETIME);
        if self.failure.is_some_and(|(_, until)| now >= until) {
            self.failure = None;
        }
    }

    pub fn note(&mut self, code: &'static str, now: u64) {
        self.failure = Some((code, now.saturating_add(LIFETIME)));
    }

    pub fn invalidate_all(&mut self, now: u64) {
        self.evidence.clear();
        if !self.queue.is_empty() {
            self.counters.superseded += self.queue.len() as u64;
            self.queue.clear();
            self.requested = false;
            self.note("CONTENT_OBSERVATION_GAP", now);
        }
    }

    pub fn request(&mut self, request: bool, now: u64) -> bool {
        self.requested |= request && !self.queue.is_empty();
        self.requested && now >= self.next_pass && self.queue.iter().any(|item| item.ready <= now)
    }

    pub fn take(&mut self, tick: u64, onset: i64) -> Option<Candidate> {
        let (index, _) = self
            .queue
            .iter()
            .enumerate()
            .filter(|(_, item)| item.ready <= tick)
            .max_by_key(|(_, item)| {
                (
                    item.attempts != 0,
                    item.priority,
                    std::cmp::Reverse(item.tick),
                )
            })?;
        let mut item = self.queue.remove(index)?;
        if item.attempts == 0 {
            item.onset = item.onset.min(onset);
        } else {
            self.counters.retry_attempts += 1;
            self.counters.maximum_retry_delay_ms = self
                .counters
                .maximum_retry_delay_ms
                .max(tick.saturating_sub(item.tick));
        }
        item.attempts += 1;
        Some(item)
    }

    pub fn finish(&mut self, mut item: Candidate, report: Report, now: u64) {
        let retryable = matches!(
            report.code,
            BUDGET_LIMIT | "CONTENT_REFERENCE_BUSY" | "CONTENT_READ_BUSY"
        );
        if retryable {
            self.counters.budget_limits += u64::from(report.code == BUDGET_LIMIT);
            let ready = now.saturating_add(INTERVAL);
            if item.attempts < ATTEMPTS && ready.saturating_sub(item.tick) < LIFETIME {
                item.ready = ready;
                item.retry_reason = Some(report.code);
                self.queue.push_back(item);
                return;
            }
            self.counters.exhausted += 1;
            self.note("CONTENT_RETRIES_EXHAUSTED", now);
        } else if matches!(
            report.code,
            "CONTENT_UNAVAILABLE"
                | "CONTENT_READ_DENIED"
                | "CONTENT_CHANGED_DURING_READ"
                | "CONTENT_OBSERVED_VERSION_UNAVAILABLE"
                | "CONTENT_REFERENCE_UNAVAILABLE"
                | "CONTENT_REFERENCE_OBJECT_CHANGED"
                | "CONTENT_FORMAT_UNDETERMINED"
        ) {
            self.counters.unavailable += 1;
            self.note(report.code, now);
        } else if now.saturating_sub(item.tick) >= LIFETIME {
            self.counters.expired += 1;
            self.note("CONTENT_ANALYSIS_EXPIRED", now);
            return;
        } else if item.attempts > 1 {
            self.counters.retry_completed += 1;
        }
        self.evidence
            .retain(|entry| entry.fingerprint != item.fingerprint);
        if self.evidence.len() == CAPACITY {
            self.evidence.pop_front();
        }
        self.evidence.push_back(Evidence {
            fingerprint: item.fingerprint,
            version: item.version,
            observed: item.tick,
            report,
        });
    }

    pub fn signal(&self) -> Option<ContentSignal> {
        self.evidence
            .iter()
            .filter_map(|entry| entry.report.signal())
            .max_by_key(|signal| signal.points())
    }

    pub fn reports(&self) -> Vec<Report> {
        self.evidence
            .iter()
            .map(|entry| entry.report.clone())
            .collect()
    }

    pub fn status(&self, now: u64) -> Status {
        let retry_pending = self.queue.iter().filter(|item| item.attempts != 0).count();
        let pending = if self.requested { self.queue.len() } else { 0 };
        let incomplete = self.failure.is_some();
        Status {
            state: if incomplete {
                "incomplete"
            } else if retry_pending != 0 {
                "deferred"
            } else if pending != 0 {
                "pending"
            } else {
                "idle"
            },
            pending,
            retry_pending,
            incomplete,
            last_reason: self.failure.map(|(code, _)| code).or_else(|| {
                self.queue
                    .iter()
                    .filter(|item| item.retry_reason.is_some())
                    .min_by_key(|item| item.ready)
                    .and_then(|item| item.retry_reason)
            }),
            next_retry_ms: self
                .queue
                .iter()
                .filter(|item| item.attempts != 0)
                .map(|item| item.ready.max(self.next_pass).saturating_sub(now))
                .min(),
            counters: self.counters,
        }
    }

    pub fn missing_version(candidate: &Candidate) -> Report {
        Report::missing(
            "CONTENT_OBSERVED_VERSION_UNAVAILABLE",
            Path::new(candidate.path.as_ref()),
        )
    }
}
