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
    pub confidence: DecisionConfidence,
    pub enforcement: EnforcementEligibility,
    pub response_mode: &'static str,
    pub audit_plan: Vec<&'static str>,
    pub automatic_recovery: &'static str,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionConfidence {
    Insufficient,
    Limited,
    Corroborated,
}

#[derive(Clone, Serialize)]
pub struct EnforcementEligibility {
    eligible: bool,
    reasons: Vec<&'static str>,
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
    let confidence = if gap || score.incomplete || score.windows[1].bitmap_saturated || !high {
        DecisionConfidence::Insufficient
    } else if score.evidence[3]
        .normalized_bp
        .is_some_and(|evidence| evidence >= 8_000)
        && score.evidence[2]
            .normalized_bp
            .is_some_and(|evidence| evidence >= 5_000)
    {
        DecisionConfidence::Corroborated
    } else {
        DecisionConfidence::Limited
    };
    let mut reasons = vec!["VERIFIED_PLATFORM_ENFORCEMENT_UNAVAILABLE"];
    if score.incomplete || gap {
        reasons.push("INCOMPLETE_OBSERVATION");
    }
    if !matches!(confidence, DecisionConfidence::Corroborated) {
        reasons.push("INSUFFICIENT_CORROBORATION");
    }
    if score.windows[1].events_with_pid == 0 {
        reasons.push("PROCESS_ATTRIBUTION_UNAVAILABLE");
    }
    if !matches!(mode, ProtectionProfile::Active | ProtectionProfile::Strict) {
        reasons.push("POLICY_DOES_NOT_ALLOW_ENFORCEMENT");
    }
    let investigation = level >= Level::Suspicious || gap;
    let preserve = gap
        || high
        || (matches!(mode, ProtectionProfile::Active | ProtectionProfile::Strict)
            && level >= Level::Suspicious);
    let notify = high || (mode == ProtectionProfile::Strict && level >= Level::Suspicious);
    let review = level == Level::Critical && score.score >= policy.response.minimum_score;
    let mut audit_plan = vec!["observe"];
    for (condition, action) in [
        (investigation, "investigate"),
        (notify, "notify"),
        (preserve, "preserve_versions"),
        (level == Level::Critical, "await_decision"),
    ] {
        if condition {
            audit_plan.push(action);
        }
    }
    Decision {
        mode,
        recommendation: match (level, gap) {
            (Level::Critical, _) => "RISK_REVIEW_RECOVERY_CANDIDATES",
            (Level::High, _) => "RISK_REVIEW_INCIDENT",
            (_, true) => "RISK_RECONCILE_AND_REVIEW_GAP",
            (Level::Suspicious, _) => "RISK_INVESTIGATE_ANOMALY",
            _ => "RISK_OBSERVE",
        },
        investigation,
        protect_previous: preserve,
        mark_later: high,
        notify,
        candidate_review: review,
        prevention_available: false,
        confidence,
        enforcement: EnforcementEligibility {
            eligible: false,
            reasons,
        },
        response_mode: "audit",
        audit_plan,
        automatic_recovery: "disabled_no_verified_chain",
    }
}
