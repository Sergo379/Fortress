use fortress_core::ProtectionProfile;
use fortress_ipc::{DetectionPolicy, RiskModel};
use serde::Serialize;

use super::{
    analysis,
    model::{Assessment, Level},
};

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
    pub verified_content_sample: bool,
    pub telemetry_incomplete: bool,
    pub content_analysis_incomplete: bool,
    pub content_analysis_pending: bool,
    pub content_analysis_reason: Option<&'static str>,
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
    score: &mut Assessment,
    gap: bool,
    analysis: Option<&analysis::Status>,
    inherited: ProtectionProfile,
    policy: &DetectionPolicy,
) -> Decision {
    let level = score.level;
    let mode = policy.mode.unwrap_or(inherited);
    let high = level >= Level::High;
    let sequential = policy.model == RiskModel::Sequential;
    let thresholds = &policy.decision_thresholds;
    let confirmed_content = score.incident_signals.iter().flatten().any(|reason| {
        matches!(
            *reason,
            "RISK_VERIFIED_PREFIX_REGRESSION" | "RISK_VERIFIED_ZERO_FILL"
        )
    });
    let telemetry_incomplete = gap || score.incomplete || score.windows[1].bitmap_saturated;
    let content_analysis_incomplete = analysis.is_some_and(|status| status.incomplete);
    let content_analysis_pending = analysis.is_some_and(|status| status.pending != 0);
    // Qualify the detector result without changing the score or candidate signal.
    score.incomplete = telemetry_incomplete || content_analysis_incomplete;
    let complete =
        !telemetry_incomplete && !content_analysis_incomplete && !content_analysis_pending;
    let confidence = if !complete || score.names_only {
        DecisionConfidence::Insufficient
    } else if confirmed_content {
        DecisionConfidence::Corroborated
    } else if score.incident_candidate {
        DecisionConfidence::Limited
    } else {
        DecisionConfidence::Insufficient
    };
    let mut reasons = vec!["VERIFIED_PLATFORM_ENFORCEMENT_UNAVAILABLE"];
    if telemetry_incomplete {
        reasons.push("INCOMPLETE_OBSERVATION");
    }
    if content_analysis_incomplete || content_analysis_pending {
        reasons.push("INCOMPLETE_CONTENT_ANALYSIS");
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
    let investigation = register_incident
        || (sequential && (score.next_analysis || score.names_only))
        || analysis.is_some_and(analysis::Status::unresolved);
    let (preserve, notify, mark_later) = if sequential {
        (
            gap || (score.incident_candidate && score.score >= thresholds.preserve),
            score.incident_candidate && score.score >= thresholds.notify,
            score.incident_candidate && complete && score.score >= thresholds.preserve,
        )
    } else {
        (
            gap || high
                || (matches!(mode, ProtectionProfile::Active | ProtectionProfile::Strict)
                    && level >= Level::Suspicious),
            high || (mode == ProtectionProfile::Strict && level >= Level::Suspicious),
            high && complete,
        )
    };
    let review = score.incident_candidate
        && complete
        && level == Level::Critical
        && score.score >= policy.response.minimum_score;
    let mut audit_plan = vec!["observe"];
    for (condition, action) in [
        (investigation, "investigate"),
        (notify, "notify"),
        (preserve, "preserve_versions"),
        (review, "await_decision"),
    ] {
        if condition {
            audit_plan.push(action);
        }
    }
    Decision {
        mode,
        recommendation: if telemetry_incomplete {
            "RISK_RECONCILE_AND_REVIEW_GAP"
        } else if content_analysis_incomplete || content_analysis_pending {
            "RISK_ANALYSIS_UNCERTAIN"
        } else if score.names_only {
            "RISK_REVIEW_NAME_CHANGES"
        } else {
            match level {
                Level::Critical if review => "RISK_REVIEW_RECOVERY_CANDIDATES",
                Level::High | Level::Critical => "RISK_REVIEW_INCIDENT",
                Level::Suspicious => "RISK_INVESTIGATE_ANOMALY",
                _ if score.incident_candidate => "RISK_INVESTIGATE_SEQUENCE",
                _ => "RISK_OBSERVE",
            }
        },
        investigation,
        register_incident,
        protect_previous: preserve,
        mark_later,
        notify,
        candidate_review: review,
        prevention_available: false,
        confidence,
        verified_content_sample: confirmed_content,
        telemetry_incomplete,
        content_analysis_incomplete,
        content_analysis_pending,
        content_analysis_reason: analysis.and_then(|status| status.last_reason),
        enforcement: EnforcementEligibility {
            eligible: false,
            reasons,
        },
        response_mode: "audit",
        audit_plan,
        automatic_recovery: "disabled_no_verified_chain",
    }
}
