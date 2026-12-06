use fortress_core::ProtectionProfile;
use fortress_ipc::{DetectionPolicy, RiskModel};
use serde::Serialize;

use super::model::{Assessment, Level};

#[derive(Clone, Serialize)]
pub struct Decision {
    pub mode: ProtectionProfile,
    pub recommendation: &'static str,
    pub investigation: bool,
    pub register_incident: bool,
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
    let sequential = policy.model == RiskModel::Sequential;
    let thresholds = &policy.decision_thresholds;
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
    if sequential && score.score < thresholds.contain {
        reasons.push("RISK_BELOW_CONTAINMENT_THRESHOLD");
    }
    let register_incident = score.incident_candidate || gap;
    let investigation = register_incident || (sequential && score.next_analysis);
    let (preserve, notify, mark_later) = if sequential {
        (
            gap || (register_incident && score.score >= thresholds.preserve),
            register_incident && score.score >= thresholds.notify,
            register_incident && score.score >= thresholds.preserve,
        )
    } else {
        (
            gap || high
                || (matches!(mode, ProtectionProfile::Active | ProtectionProfile::Strict)
                    && level >= Level::Suspicious),
            high || (mode == ProtectionProfile::Strict && level >= Level::Suspicious),
            high,
        )
    };
    let review = register_incident
        && level == Level::Critical
        && score.score >= policy.response.minimum_score;
    let mut audit_plan = vec!["observe"];
    for (condition, action) in [
        (investigation, "investigate"),
        (notify, "notify"),
        (preserve, "preserve_versions"),
        (
            register_incident && level == Level::Critical,
            "await_decision",
        ),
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
            (_, _) if score.incident_candidate => "RISK_INVESTIGATE_SEQUENCE",
            _ => "RISK_OBSERVE",
        },
        investigation,
        register_incident,
        protect_previous: preserve,
        mark_later,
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
