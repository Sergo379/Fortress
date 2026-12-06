use fortress_core::{DirectoryId, IncidentId, ProtectionProfile};
use serde::{Deserialize, Serialize};

use crate::Page;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "type",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum RiskCommand {
    Status,
    Diagnostics,
    Directory {
        id: DirectoryId,
    },
    Incidents {
        active: bool,
        page: Page,
    },
    SearchIncidents(IncidentFilter),
    Incident {
        id: IncidentId,
    },
    History {
        id: IncidentId,
        page: Page,
    },
    Versions {
        id: IncidentId,
        page: Page,
    },
    Resolve {
        id: IncidentId,
        outcome: ReviewOutcome,
    },
    RefuseRecovery {
        id: IncidentId,
    },
    Policies(Page),
    Policy {
        directory: Option<DirectoryId>,
    },
    Validate(DetectionPolicy),
    Update {
        directory: Option<DirectoryId>,
        policy: DetectionPolicy,
    },
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct IncidentFilter {
    pub page: Page,
    pub state: Option<String>,
    pub level: Option<String>,
    pub directory: Option<DirectoryId>,
    pub earliest: Option<i64>,
    pub latest: Option<i64>,
}

impl RiskCommand {
    pub const fn mutates(&self) -> bool {
        matches!(
            self,
            Self::Resolve { .. } | Self::RefuseRecovery { .. } | Self::Update { .. }
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewOutcome {
    Benign,
    Reviewed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisDepth {
    Fast,
    Context,
    Full,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskModel {
    #[default]
    Legacy,
    Calibrated,
    Sequential,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectionPolicy {
    pub model: RiskModel,
    /// Intensity, breadth, operation impact, content, context, duration, cross-root.
    pub weights: [u8; 7],
    pub thresholds: [u8; 3],
    pub windows_seconds: [u32; 5],
    pub hysteresis_points: u8,
    pub pressure_units: u16,
    pub minimum_files: u16,
    pub breadth_percent: u8,
    pub sustain_seconds: u16,
    pub content_score: u8,
    pub content_files: u8,
    pub content_bytes: u16,
    pub content_budget_ms: u16,
    pub analysis: AnalysisDepth,
    pub mode: Option<ProtectionProfile>,
    pub history_days: u16,
    pub decision_thresholds: DecisionThresholds,
    pub response: RecoveryAdvice,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DecisionThresholds {
    pub incident: u8,
    pub notify: u8,
    pub preserve: u8,
    pub contain: u8,
}

impl Default for DecisionThresholds {
    fn default() -> Self {
        Self {
            incident: 30,
            notify: 60,
            preserve: 55,
            contain: 80,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecoveryAdvice {
    pub wait_seconds: u32,
    pub minimum_score: u8,
    pub default_action: DefaultResponse,
    pub require_candidate: bool,
    pub require_integrity: bool,
    pub require_confirmed_containment: bool,
    pub allow_automatic_recovery: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultResponse {
    AwaitDecision,
}

impl Default for RecoveryAdvice {
    fn default() -> Self {
        Self {
            wait_seconds: 60,
            minimum_score: 80,
            default_action: DefaultResponse::AwaitDecision,
            require_candidate: true,
            require_integrity: true,
            require_confirmed_containment: true,
            allow_automatic_recovery: false,
        }
    }
}

impl Default for DetectionPolicy {
    fn default() -> Self {
        Self {
            model: RiskModel::Sequential,
            weights: [8, 8, 52, 24, 3, 5, 0],
            thresholds: [30, 60, 80],
            windows_seconds: [1, 10, 60, 900, 86_400],
            hysteresis_points: 5,
            pressure_units: 48,
            minimum_files: 16,
            breadth_percent: 35,
            sustain_seconds: 8,
            content_score: 24,
            content_files: 4,
            content_bytes: 4096,
            content_budget_ms: 35,
            analysis: AnalysisDepth::Full,
            mode: None,
            history_days: 90,
            decision_thresholds: DecisionThresholds::default(),
            response: RecoveryAdvice::default(),
        }
    }
}

impl DetectionPolicy {
    pub fn calibrated() -> Self {
        Self {
            model: RiskModel::Calibrated,
            ..Self::default()
        }
    }

    pub fn legacy() -> Self {
        Self {
            model: RiskModel::Legacy,
            weights: [20, 15, 20, 20, 10, 10, 5],
            response: RecoveryAdvice {
                wait_seconds: 300,
                ..RecoveryAdvice::default()
            },
            ..Self::default()
        }
    }

    pub fn valid(&self) -> bool {
        self.weights
            .iter()
            .map(|weight| u16::from(*weight))
            .sum::<u16>()
            == 100
            && self.thresholds[0] > 0
            && self.thresholds[2] <= 100
            && self.thresholds.is_sorted_by(|a, b| a < b)
            && self.hysteresis_points < self.thresholds[0]
            && self.hysteresis_points <= 20
            && self.windows_seconds[0] >= 1
            && self.windows_seconds[4] <= 86_400
            && self.windows_seconds.is_sorted_by(|a, b| a < b)
            && (4..=10_000).contains(&self.pressure_units)
            && (2..=1024).contains(&self.minimum_files)
            && (1..=100).contains(&self.breadth_percent)
            && (1..=600).contains(&self.sustain_seconds)
            && (1..=100).contains(&self.content_score)
            && (1..=8).contains(&self.content_files)
            && (256..=8192).contains(&self.content_bytes)
            && (1..=200).contains(&self.content_budget_ms)
            && (1..=3650).contains(&self.history_days)
            && (5..=86_400).contains(&self.response.wait_seconds)
            && (60..=100).contains(&self.response.minimum_score)
            && (1..=100).contains(&self.decision_thresholds.incident)
            && [
                self.decision_thresholds.notify,
                self.decision_thresholds.preserve,
                self.decision_thresholds.contain,
            ]
            .into_iter()
            .all(|threshold| (self.decision_thresholds.incident..=100).contains(&threshold))
            && self.response.require_candidate
            && self.response.require_integrity
            && self.response.require_confirmed_containment
    }
}
