use std::mem::size_of;

use fortress_core::{DirectoryId, FileOperation, ObjectKind};
use fortress_ipc::{AnalysisDepth, DetectionPolicy, RiskModel};
use serde::Serialize;

const SEGMENTS: usize = 11;
const MAP_WORDS: usize = 16;
const MAP_BITS: usize = MAP_WORDS * u64::BITS as usize;
const BASIS: u16 = 10_000;
const RECENT_CREATIONS: usize = 256;
const INITIAL_WRITE_MS: u64 = 750;
const RECENT_CHANGES: usize = 128;
const REPLACEMENT_MS: u64 = 1500;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContentSignal {
    Prefix(u16),
    VerifiedZeroFill,
}

impl ContentSignal {
    pub fn points(self) -> u16 {
        match self {
            Self::Prefix(points) => points,
            Self::VerifiedZeroFill => BASIS,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Normal,
    Suspicious,
    High,
    Critical,
}

impl Level {
    pub fn classify(score: u8, [suspicious, high, critical]: [u8; 3]) -> Self {
        if score >= critical {
            Self::Critical
        } else if score >= high {
            Self::High
        } else if score >= suspicious {
            Self::Suspicious
        } else {
            Self::Normal
        }
    }

    pub fn threshold(self, policy: &DetectionPolicy) -> u8 {
        match self {
            Self::Normal => 0,
            Self::Suspicious => policy.thresholds[0],
            Self::High => policy.thresholds[1],
            Self::Critical => policy.thresholds[2],
        }
    }
}

#[derive(Clone, Debug)]
pub struct Observation {
    pub tick: u64,
    pub utc: i64,
    pub fingerprint: u64,
    pub operation: FileOperation,
    pub object: ObjectKind,
    pub extension_changed: bool,
    pub moved: bool,
    pub size_changed: Option<bool>,
    pub truncated: bool,
    pub nonempty: bool,
    pub attributed: bool,
    pub known_before: bool,
}

impl Observation {
    fn impact(&self) -> usize {
        match (self.operation, self.object) {
            (FileOperation::Remove, ObjectKind::Directory) => 6,
            (FileOperation::Remove, _) => 4,
            (FileOperation::Rename, _) if self.extension_changed => 5,
            (FileOperation::Modify, ObjectKind::Directory) => 0,
            (FileOperation::Modify, _) if self.size_changed == Some(true) => 2,
            (FileOperation::Modify, _) => 1,
            _ => 0,
        }
    }

    fn destructive(&self) -> usize {
        match self.operation {
            FileOperation::Remove => self.impact(),
            FileOperation::Rename if self.extension_changed => self.impact(),
            FileOperation::Modify if self.size_changed == Some(true) => 1,
            _ => 0,
        }
    }
}

#[derive(Clone)]
struct Slot {
    epoch: u64,
    counts: [u32; 4],
    directories: u32,
    moves: u32,
    extensions: u32,
    pressure: u32,
    destructive: u32,
    attributed: u32,
    known: u32,
    changed_sizes: u32,
    unique: [u64; MAP_WORDS],
    impacted: [u64; MAP_WORDS],
    first: Option<(u64, i64)>,
    last: u64,
    latest_event: u64,
}

impl Default for Slot {
    fn default() -> Self {
        Self {
            epoch: u64::MAX,
            counts: [0; 4],
            directories: 0,
            moves: 0,
            extensions: 0,
            pressure: 0,
            destructive: 0,
            attributed: 0,
            known: 0,
            changed_sizes: 0,
            unique: [0; MAP_WORDS],
            impacted: [0; MAP_WORDS],
            first: None,
            last: 0,
            latest_event: 0,
        }
    }
}

fn insert(map: &mut [u64; MAP_WORDS], value: u64) {
    let index = value as usize % MAP_BITS;
    map[index / 64] |= 1 << (index % 64);
}

impl Slot {
    fn record(&mut self, event: &Observation, impact: usize, destructive: usize) {
        self.latest_event = self.latest_event.max(event.tick);
        let op = match event.operation {
            FileOperation::Create => 0,
            FileOperation::Modify => 1,
            FileOperation::Remove => 2,
            FileOperation::Rename => 3,
        };
        self.counts[op] = self.counts[op].saturating_add(1);
        self.directories = self
            .directories
            .saturating_add(u32::from(event.object == ObjectKind::Directory));
        self.moves = self.moves.saturating_add(u32::from(event.moved));
        self.extensions = self
            .extensions
            .saturating_add(u32::from(event.extension_changed));
        self.pressure = self.pressure.saturating_add(impact as u32);
        self.destructive = self.destructive.saturating_add(destructive as u32);
        self.attributed = self.attributed.saturating_add(u32::from(event.attributed));
        self.known = self
            .known
            .saturating_add(u32::from(event.object != ObjectKind::Unknown));
        self.changed_sizes = self.changed_sizes.saturating_add(u32::from(
            impact > 0
                && event.operation == FileOperation::Modify
                && event.size_changed == Some(true),
        ));
        if event.object != ObjectKind::Directory {
            insert(&mut self.unique, event.fingerprint);
        }
        if impact > 0 {
            insert(&mut self.impacted, event.fingerprint);
            self.first.get_or_insert((event.tick, event.utc));
            self.last = event.tick;
        }
    }
}

struct Ring {
    width: u64,
    interval: u64,
    slots: Box<[Slot]>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Window {
    pub interval_ms: u64,
    pub resolution_ms: u64,
    pub creates: u64,
    pub modifies: u64,
    pub removes: u64,
    pub renames: u64,
    pub directory_events: u64,
    pub moves: u64,
    pub extension_changes: u64,
    pub estimated_unique: u64,
    pub estimated_affected: u64,
    pub bitmap_saturated: bool,
    pub known_objects: u64,
    pub events_with_pid: u64,
    pub pressure: u64,
    pub destructive: u64,
    pub changed_sizes: u64,
    #[serde(skip)]
    first: Option<(u64, i64)>,
    #[serde(skip)]
    last: u64,
}

impl Window {
    fn events(&self) -> u64 {
        self.creates + self.modifies + self.removes + self.renames
    }
}

fn estimate(map: &[u64; MAP_WORDS], maximum: u64) -> (u64, bool) {
    let occupied = map
        .iter()
        .map(|word| word.count_ones() as usize)
        .sum::<usize>();
    let saturated = occupied >= MAP_BITS * 95 / 100;
    if occupied == 0 {
        return (0, false);
    }
    let empty = (MAP_BITS - occupied).max(1);
    let estimate = (-(MAP_BITS as f64) * (empty as f64 / MAP_BITS as f64).ln()).round() as u64;
    (estimate.min(maximum), saturated)
}

impl Ring {
    fn new(seconds: u32) -> Self {
        let interval = u64::from(seconds) * 1000;
        Self {
            width: interval.div_ceil((SEGMENTS - 1) as u64),
            interval,
            slots: vec![Slot::default(); SEGMENTS].into_boxed_slice(),
        }
    }

    fn put(&mut self, event: &Observation, impact: usize, destructive: usize) {
        let epoch = event.tick / self.width;
        let slot = &mut self.slots[(epoch % SEGMENTS as u64) as usize];
        if slot.epoch != epoch {
            *slot = Slot {
                epoch,
                ..Slot::default()
            };
        }
        slot.record(event, impact, destructive);
    }

    fn read(&self, now: u64) -> Window {
        let mut result = Window {
            interval_ms: self.interval,
            resolution_ms: self.width,
            ..Window::default()
        };
        let mut found = [0; MAP_WORDS];
        let mut impact = [0; MAP_WORDS];
        let first = now.saturating_sub(self.interval) / self.width;
        let last = now / self.width;
        for slot in self.slots.iter().filter(|slot| {
            (first..=last).contains(&slot.epoch)
                && now.saturating_sub(slot.latest_event) <= self.interval
        }) {
            result.creates += u64::from(slot.counts[0]);
            result.modifies += u64::from(slot.counts[1]);
            result.removes += u64::from(slot.counts[2]);
            result.renames += u64::from(slot.counts[3]);
            result.directory_events += u64::from(slot.directories);
            result.moves += u64::from(slot.moves);
            result.extension_changes += u64::from(slot.extensions);
            result.pressure += u64::from(slot.pressure);
            result.destructive += u64::from(slot.destructive);
            result.changed_sizes += u64::from(slot.changed_sizes);
            result.known_objects += u64::from(slot.known);
            result.events_with_pid += u64::from(slot.attributed);
            if let Some(start) = slot.first
                && result.first.is_none_or(|first| start.0 < first.0)
            {
                result.first = Some(start);
            }
            result.last = result.last.max(slot.last);
            for ((known, impacted), (slot_known, slot_impact)) in found
                .iter_mut()
                .zip(&mut impact)
                .zip(slot.unique.iter().zip(slot.impacted.iter()))
            {
                *known |= slot_known;
                *impacted |= slot_impact;
            }
        }
        let (unique, a) = estimate(&found, result.events());
        let (affected, b) = estimate(&impact, result.events());
        result.estimated_unique = unique;
        result.estimated_affected = affected;
        result.bitmap_saturated = a || b;
        result
    }
}

pub struct Model {
    rings: [Ring; 5],
    baseline: u64,
    baseline_samples: u32,
    last_baseline: u64,
    last_level: Level,
    lower_since: Option<u64>,
    created: Box<[Option<(u64, u64)>]>,
    changes: Box<[Option<RecentChange>]>,
}

#[derive(Clone, Copy, PartialEq)]
enum Change {
    Removed,
    Replaced,
    Truncated,
}

#[derive(Clone, Copy)]
struct RecentChange {
    path: u64,
    tick: u64,
    change: Change,
}

#[derive(Clone, Debug, Default, Serialize)]
struct Sequence {
    unreplaced_short: u64,
    unreplaced_context: u64,
    settled_short: u64,
    settled_context: u64,
    paired_replacements: u64,
    pending_truncations: u64,
    truncated: u64,
    oldest_loss_age_ms: u64,
}

impl Sequence {
    fn collect(changes: &[Option<RecentChange>], now: u64) -> Self {
        let mut sequence = Self::default();
        for entry in changes.iter().flatten() {
            let age = now.saturating_sub(entry.tick);
            match entry.change {
                Change::Removed if age <= 60_000 => {
                    sequence.unreplaced_context += 1;
                    sequence.unreplaced_short += u64::from(age <= 10_000);
                    if age > REPLACEMENT_MS {
                        sequence.settled_context += 1;
                        sequence.settled_short += u64::from(age <= 10_000);
                    }
                    sequence.oldest_loss_age_ms = sequence.oldest_loss_age_ms.max(age);
                }
                Change::Replaced if age <= 10_000 => sequence.paired_replacements += 1,
                Change::Truncated if age <= 10_000 => {
                    if age >= INITIAL_WRITE_MS {
                        sequence.truncated += 1;
                    } else {
                        sequence.pending_truncations += 1;
                    }
                }
                _ => {}
            }
        }
        sequence
    }

    fn reasons(
        &self,
        burst: &Window,
        population: Option<u64>,
        content: Option<ContentSignal>,
    ) -> [Option<&'static str>; 6] {
        let material_share =
            population.is_some_and(|files| self.settled_short.saturating_mul(4) >= files.max(1));
        // The live inventory is updated during the burst. Add the unresolved
        // paths to estimate the prior population instead of dividing by the
        // smaller, surviving tree. Require several distinct confirmed removals.
        let small_root_loss = self.settled_short >= 4
            && population.is_some_and(|remaining| remaining <= self.settled_short);
        let short_loss = small_root_loss
            || (self.settled_short >= 12 && (material_share || self.settled_short >= 24));
        let recurring_loss = self.settled_context >= 16
            && self.settled_short >= 4
            && self.settled_context.saturating_sub(self.settled_short) >= 4;
        // Removals and truncations are disjoint in the per-path table. A known
        // inventory lets a material mixed loss in a small root stand on its own.
        let mixed_scope_loss = self.settled_short >= 2
            && self.truncated > 0
            && population.is_some_and(|files| {
                files > 0 && self.settled_short.saturating_add(self.truncated) >= files.div_ceil(3)
            });
        [
            (content == Some(ContentSignal::Prefix(BASIS)))
                .then_some("RISK_VERIFIED_PREFIX_REGRESSION"),
            (self.truncated >= 2).then_some("RISK_MULTIPLE_TRUNCATIONS"),
            (short_loss || recurring_loss).then_some("RISK_UNREPLACED_PATH_LOSS"),
            (self.settled_short >= 5
                && burst.changed_sizes >= 10
                && burst.estimated_affected >= 16)
                .then_some("RISK_DELETIONS_WITH_RESIZING"),
            (content == Some(ContentSignal::VerifiedZeroFill)).then_some("RISK_VERIFIED_ZERO_FILL"),
            mixed_scope_loss.then_some("RISK_LOSS_AND_TRUNCATION_SHARE"),
        ]
    }
}

impl Model {
    pub fn new(policy: &DetectionPolicy) -> Self {
        Self {
            rings: policy.windows_seconds.map(Ring::new),
            baseline: 0,
            baseline_samples: 0,
            last_baseline: 0,
            last_level: Level::Normal,
            lower_since: None,
            created: vec![None; RECENT_CREATIONS].into_boxed_slice(),
            changes: if policy.model == RiskModel::Sequential {
                vec![None; RECENT_CHANGES].into_boxed_slice()
            } else {
                Box::default()
            },
        }
    }

    pub fn record(&mut self, event: &Observation) {
        let slot = &mut self.created[event.fingerprint as usize % RECENT_CREATIONS];
        let known_creation = slot.is_some_and(|(identity, tick)| {
            identity == event.fingerprint && event.tick.saturating_sub(tick) <= INITIAL_WRITE_MS
        });
        let initial_write = event.operation == FileOperation::Modify && known_creation;
        if !self.changes.is_empty() && event.object == ObjectKind::File {
            let entry = &mut self.changes[event.fingerprint as usize % RECENT_CHANGES];
            let previous = entry.filter(|previous| previous.path == event.fingerprint);
            match event.operation {
                FileOperation::Remove if !known_creation => {
                    *entry = Some(RecentChange {
                        path: event.fingerprint,
                        tick: event.tick,
                        change: Change::Removed,
                    });
                }
                FileOperation::Create | FileOperation::Rename
                    if previous.is_some_and(|previous| {
                        previous.change == Change::Removed
                            && event.tick.saturating_sub(previous.tick) <= REPLACEMENT_MS
                    }) =>
                {
                    *entry = Some(RecentChange {
                        path: event.fingerprint,
                        tick: event.tick,
                        change: Change::Replaced,
                    });
                }
                FileOperation::Modify if event.truncated && !initial_write => {
                    *entry = Some(RecentChange {
                        path: event.fingerprint,
                        tick: event.tick,
                        change: Change::Truncated,
                    });
                }
                FileOperation::Modify | FileOperation::Create
                    if event.nonempty
                        && previous
                            .is_some_and(|previous| previous.change == Change::Truncated) =>
                {
                    *entry = None;
                }
                _ => {}
            }
        }
        match event.operation {
            FileOperation::Create if event.object == ObjectKind::File && !event.known_before => {
                *slot = Some((event.fingerprint, event.tick));
            }
            FileOperation::Remove | FileOperation::Rename if known_creation => *slot = None,
            _ => {}
        }
        let (impact, destructive) = if initial_write {
            (0, 0)
        } else {
            (event.impact(), event.destructive())
        };
        for ring in &mut self.rings {
            ring.put(event, impact, destructive);
        }
    }

    pub fn memory_bytes(model: RiskModel) -> usize {
        size_of::<Self>()
            + 5 * SEGMENTS * size_of::<Slot>()
            + RECENT_CREATIONS * size_of::<Option<(u64, u64)>>()
            + if model == RiskModel::Sequential {
                RECENT_CHANGES * size_of::<Option<RecentChange>>()
            } else {
                0
            }
    }

    pub fn windows(&self, now: u64) -> [Window; 5] {
        std::array::from_fn(|index| self.rings[index].read(now))
    }

    pub fn assess(&mut self, input: AssessmentInput<'_>) -> Assessment {
        let AssessmentInput {
            directory,
            now,
            utc,
            population,
            incomplete,
            other_roots,
            content,
            policy,
            version,
            incident,
        } = input;
        let windows = self.windows(now);
        let immediate = &windows[0];
        let burst = &windows[1];
        let onset_utc = windows[2].first.map_or(utc, |(_, utc)| utc);
        let distinct = ratio(burst.estimated_affected, u64::from(policy.minimum_files));
        let broadest = u64::from(policy.minimum_files) * 4;
        let baseline = if self.baseline_samples >= 3 {
            self.baseline / 2
        } else {
            0
        };
        // Deletions and extension transitions retain their absolute contribution
        // even if ordinary edit intensity has risen for this root.
        let adjusted = burst
            .pressure
            .saturating_sub(baseline.min(burst.pressure.saturating_sub(burst.destructive)));
        let short_limit = (u64::from(policy.pressure_units) / 2).max(4);
        let activity = ratio(immediate.pressure, short_limit)
            .max(ratio(adjusted, u64::from(policy.pressure_units)));
        let intensity = product(activity, distinct);
        let breadth = (!incomplete).then_some(population).flatten().map(|count| {
            let target = (count * u64::from(policy.breadth_percent))
                .div_ceil(100)
                .clamp(2, broadest);
            product(ratio(burst.estimated_affected, target), distinct)
        });
        let limit = u64::from(policy.pressure_units);
        let mut operation = product(
            ratio(burst.destructive, u64::from(policy.pressure_units)),
            distinct,
        );
        let calibrated = policy.model != RiskModel::Legacy;
        let sequential = policy.model == RiskModel::Sequential;
        if calibrated {
            // Creation-heavy turnover and resizing are ambiguous. Give stronger
            // weight to displacement of existing names without replacement.
            let turnover = burst.removes.min(burst.creates);
            let displacement =
                burst.removes.saturating_sub(turnover) * 4 + turnover + burst.extension_changes * 5;
            let resized = ratio(burst.changed_sizes, limit).min(BASIS / 3);
            operation = product(ratio(displacement, limit * 4).max(resized), distinct);
        }
        let raised = intensity >= BASIS / 3 || operation >= BASIS / 3;
        let context = policy.analysis != AnalysisDepth::Fast && raised;
        let duration = context.then(|| {
            let elapsed = burst
                .first
                .map_or(0, |(tick, _)| burst.last.saturating_sub(tick));
            product(
                ratio(elapsed, u64::from(policy.sustain_seconds) * 1000),
                distinct,
            )
        });
        let content = content.filter(|signal| {
            policy.analysis == AnalysisDepth::Full
                && (sequential || *signal != ContentSignal::VerifiedZeroFill)
        });
        let mut features = [
            Some(intensity),
            breadth,
            Some(operation),
            content.map(ContentSignal::points),
            None,
            duration,
            context.then_some(if other_roots > 0 { BASIS } else { 0 }),
        ];
        if calibrated {
            // Breadth and duration describe the same burst as intensity. Scale
            // their contributions by displacement rather than repeating intensity.
            features[1] = breadth.map(|breadth| product(breadth, operation));
            features[5] = duration.map(|duration| product(duration, operation));
            features[6] = None;
        }
        let (score, coverage, evidence) = weight(features, policy.weights);
        let sequence = sequential.then(|| Sequence::collect(&self.changes, now));
        let signals = sequence.as_ref().map_or([None; 6], |sequence| {
            sequence.reasons(burst, population.filter(|_| !incomplete), content)
        });
        // An elevated score can come from deletion notices that precede replacements.
        // Keep the score visible while the path-based evidence is still pending.
        let awaiting_replacement = !incomplete
            && burst.removes != 0
            && sequence.as_ref().is_some_and(|sequence| {
                sequence.unreplaced_short > sequence.settled_short
                    && sequence.settled_short < u64::from(policy.minimum_files).div_ceil(2)
            });
        let corroborated = signals.iter().any(Option::is_some);
        // Names may change in bulk without any loss. Keep the score and the
        // investigation hint, and require another observation for an incident.
        let names_only = sequential
            && burst.extension_changes != 0
            && burst.changed_sizes == 0
            && sequence
                .as_ref()
                .is_some_and(|sequence| sequence.settled_short == 0)
            && !corroborated;
        let level = if names_only {
            self.hysteresis(
                score.min(policy.thresholds[1].saturating_sub(1)),
                now,
                policy,
            )
            .min(Level::Suspicious)
        } else {
            self.hysteresis(score, now, policy)
        };
        let incident_candidate = if sequential {
            (score >= policy.decision_thresholds.incident && !awaiting_replacement && !names_only)
                || corroborated
        } else {
            level >= Level::Suspicious
        };
        if !incomplete
            && !incident
            && !incident_candidate
            && level == Level::Normal
            && now.saturating_sub(self.last_baseline) >= 60_000
        {
            self.baseline =
                (self.baseline * 7 + burst.pressure.min(u64::from(policy.pressure_units))) / 8;
            self.baseline_samples = self.baseline_samples.saturating_add(1);
            self.last_baseline = now;
        }
        Assessment {
            directory,
            utc,
            level,
            score,
            coverage,
            policy_version: version,
            incomplete,
            model: policy.model,
            incident_candidate,
            awaiting_replacement,
            names_only,
            incident_signals: signals,
            sequence,
            evidence,
            next_analysis: policy.analysis == AnalysisDepth::Full
                && if calibrated {
                    burst.changed_sizes != 0
                        || burst.extension_changes != 0
                        || (sequential && immediate.modifies != 0 && immediate.known_objects != 0)
                        || (immediate.estimated_affected
                            >= u64::from(policy.minimum_files).div_ceil(2)
                            && immediate.modifies > immediate.creates.saturating_mul(2))
                        || (!incomplete && raised && score >= policy.content_score)
                } else {
                    raised && score >= policy.content_score
                },
            windows,
            contextual: context,
            onset_utc,
        }
    }

    fn hysteresis(&mut self, score: u8, now: u64, policy: &DetectionPolicy) -> Level {
        let candidate = Level::classify(score, policy.thresholds);
        if candidate >= self.last_level {
            self.last_level = candidate;
            self.lower_since = None;
        } else if score.saturating_add(policy.hysteresis_points) < self.last_level.threshold(policy)
        {
            let since = *self.lower_since.get_or_insert(now);
            if now.saturating_sub(since) >= 2_000 {
                self.last_level = candidate;
                self.lower_since = None;
            }
        } else {
            self.lower_since = None;
        }
        self.last_level
    }
}

pub struct AssessmentInput<'a> {
    pub directory: DirectoryId,
    pub now: u64,
    pub utc: i64,
    pub population: Option<u64>,
    pub incomplete: bool,
    pub other_roots: usize,
    pub content: Option<ContentSignal>,
    pub policy: &'a DetectionPolicy,
    pub version: i64,
    pub incident: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Assessment {
    pub directory: DirectoryId,
    pub utc: i64,
    pub level: Level,
    pub score: u8,
    pub coverage: u8,
    pub policy_version: i64,
    pub incomplete: bool,
    pub model: RiskModel,
    pub incident_candidate: bool,
    pub awaiting_replacement: bool,
    pub names_only: bool,
    pub incident_signals: [Option<&'static str>; 6],
    sequence: Option<Sequence>,
    pub evidence: [Evidence; 7],
    pub windows: [Window; 5],
    pub next_analysis: bool,
    pub contextual: bool,
    pub onset_utc: i64,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Evidence {
    pub code: &'static str,
    pub normalized_bp: Option<u16>,
    pub weight: u8,
    pub contribution_bp: u16,
}

const CODES: [&str; 7] = [
    "RISK_INTENSITY",
    "RISK_AFFECTED_SHARE",
    "RISK_OPERATION_IMPACT",
    "RISK_CONTENT_STRUCTURE",
    "RISK_PROCESS_CONTEXT",
    "RISK_SUSTAINED",
    "RISK_MULTI_ROOT",
];

fn weight(features: [Option<u16>; 7], weights: [u8; 7]) -> (u8, u8, [Evidence; 7]) {
    let evidence = std::array::from_fn(|i| Evidence {
        code: CODES[i],
        normalized_bp: features[i],
        weight: weights[i],
        contribution_bp: ((u32::from(features[i].unwrap_or(0)) * u32::from(weights[i])) / 100)
            as u16,
    });
    let score = evidence
        .iter()
        .map(|item| item.contribution_bp)
        .sum::<u16>()
        / 100;
    let coverage = evidence
        .iter()
        .filter(|item| item.normalized_bp.is_some())
        .map(|item| item.weight)
        .sum();
    (score as u8, coverage, evidence)
}

fn ratio(value: u64, target: u64) -> u16 {
    (value.saturating_mul(u64::from(BASIS)) / target.max(1)).min(u64::from(BASIS)) as u16
}
fn product(a: u16, b: u16) -> u16 {
    ((u32::from(a) * u32::from(b)) / u32::from(BASIS)) as u16
}
