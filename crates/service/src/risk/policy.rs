use fortress_core::ProtectionProfile;
use fortress_ipc::DetectionPolicy;
use serde::Serialize;

use super::model::{Assessment, Level};

#[derive(Clone, Serialize)]
pub struct Decision {
    pub mode: ProtectionProfile,
    pub recommendation: &'static str,
    pub investigation: bool,
    pub protect_previous: bool,
    pub mark_later: bool,
    pub notify: bool,
    pub candidate_review: bool,
    pub prevention_available: bool,
}

pub fn decide(
    score: &Assessment,
    gap: bool,
    inherited: ProtectionProfile,
    policy: &DetectionPolicy,
) -> Decision {
    let level = score.level;
    let mode = policy.mode.unwrap_or(inherited);
    let high = level >= Level::High;
    let actionable = mode != ProtectionProfile::Observe;
    Decision {
        mode,
        recommendation: match (level, gap) {
            (Level::Critical, _) => "RISK_REVIEW_RECOVERY_CANDIDATES",
            (Level::High, _) => "RISK_REVIEW_INCIDENT",
            (_, true) => "RISK_RECONCILE_AND_REVIEW_GAP",
            (Level::Suspicious, _) => "RISK_INVESTIGATE_ANOMALY",
            _ => "RISK_OBSERVE",
        },
        investigation: level >= Level::Suspicious || gap,
        protect_previous: gap
            || (actionable && high)
            || (matches!(mode, ProtectionProfile::Active | ProtectionProfile::Strict)
                && level >= Level::Suspicious),
        mark_later: actionable && high,
        notify: high || (mode == ProtectionProfile::Strict && level >= Level::Suspicious),
        candidate_review: level == Level::Critical
            && actionable
            && score.score >= policy.response.minimum_score,
        prevention_available: false,
    }
}
