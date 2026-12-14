use std::io;

use fortress_core::{DirectoryId, IncidentId};
use fortress_ipc::{DetectionPolicy, Page, ReviewOutcome, RiskModel};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};

use super::{
    model::{Assessment, Level},
    policy::Decision,
};
use crate::backup::{browser, database::sql};

const HOUR_MS: i64 = 3_600_000;
const GROUP_MS: i64 = 10_000;
const HISTORY_PER_INCIDENT: i64 = 96;

pub(super) fn begin_analysis_session(conn: &Connection) -> io::Result<bool> {
    let tx = conn.unchecked_transaction().map_err(sql)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS risk_analysis_session(
        id INTEGER PRIMARY KEY CHECK(id=1), dirty INTEGER NOT NULL CHECK(dirty IN (0,1))) STRICT;
        INSERT OR IGNORE INTO risk_analysis_session(id,dirty) VALUES(1,0);",
    )
    .map_err(sql)?;
    let dirty = tx
        .query_row(
            "SELECT dirty FROM risk_analysis_session WHERE id=1",
            [],
            |row| row.get::<_, bool>(0),
        )
        .map_err(sql)?;
    tx.execute("UPDATE risk_analysis_session SET dirty=1 WHERE id=1", [])
        .map_err(sql)?;
    let legacy = review_ids(
        &tx,
        "SELECT id FROM incidents WHERE state='awaiting_decision'
        AND coalesce(json_extract(recommendation,'$.candidate_review'),0)!=1",
        [],
    )?;
    for id in legacy {
        revoke_review(&tx, &id, super::now(), "REVIEW_POLICY_NOT_SATISFIED")?;
    }
    tx.commit().map_err(sql)?;
    Ok(dirty)
}

pub(super) fn finish_analysis_session(conn: &Connection) -> io::Result<()> {
    conn.execute("UPDATE risk_analysis_session SET dirty=0 WHERE id=1", [])
        .map_err(sql)?;
    Ok(())
}

pub fn effective(
    conn: &Connection,
    directory: Option<DirectoryId>,
) -> io::Result<(i64, DetectionPolicy)> {
    let scoped = directory.map(|id| id.to_string());
    let row = conn
        .query_row(
            "SELECT revision,body FROM risk_policies WHERE scope='global' OR scope=?1
        ORDER BY CASE WHEN scope='global' THEN 1 ELSE 0 END LIMIT 1",
            [scoped],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(sql)?;
    if let Some((version, body)) = row {
        let persisted: Value = serde_json::from_str(&body).map_err(io::Error::other)?;
        let legacy = persisted.get("model").is_none();
        let mut policy: DetectionPolicy =
            serde_json::from_value(persisted).map_err(io::Error::other)?;
        if legacy {
            policy.model = RiskModel::Legacy;
        }
        if !policy.valid() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((version, policy))
    } else {
        Ok((1, DetectionPolicy::default()))
    }
}

pub fn update(
    conn: &Connection,
    directory: Option<DirectoryId>,
    policy: &DetectionPolicy,
    now: i64,
) -> io::Result<i64> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(sql)?;
    let revision = update_in(&tx, directory, policy, now)?;
    tx.commit().map_err(sql)?;
    Ok(revision)
}

pub(crate) fn update_in(
    tx: &Transaction<'_>,
    directory: Option<DirectoryId>,
    policy: &DetectionPolicy,
    now: i64,
) -> io::Result<i64> {
    if !policy.valid() || policy.response.allow_automatic_recovery {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let scope = directory.map_or_else(|| "global".into(), |id| id.to_string());
    let revision: i64 = tx
        .query_row(
            "SELECT max(1,coalesce(max(revision),1))+1 FROM risk_policies",
            [],
            |r| r.get(0),
        )
        .map_err(sql)?;
    tx.execute("INSERT INTO risk_policies VALUES(?1,?2,?3,?4)
        ON CONFLICT(scope) DO UPDATE SET revision=excluded.revision,body=excluded.body,updated_utc=excluded.updated_utc",
        params![scope,revision,encode(policy)?,now]).map_err(sql)?;
    revoke_reviews_for_policy(tx, &scope, now)?;
    Ok(revision)
}

pub(crate) fn revoke_reviews_for_policy(
    tx: &Transaction<'_>,
    scope: &str,
    now: i64,
) -> io::Result<()> {
    let ids = review_ids(
        tx,
        "SELECT DISTINCT i.id FROM incidents i JOIN incident_roots r ON r.incident=i.id
        WHERE i.state='awaiting_decision' AND (r.directory=?1 OR (?1='global' AND NOT EXISTS
        (SELECT 1 FROM risk_policies p WHERE p.scope=r.directory)))",
        [scope],
    )?;
    for id in ids {
        revoke_review(tx, &id, now, "REVIEW_POLICY_CHANGED")?;
    }
    Ok(())
}

fn review_ids(
    conn: &Connection,
    query: &str,
    params: impl rusqlite::Params,
) -> io::Result<Vec<String>> {
    conn.prepare(query)
        .map_err(sql)?
        .query_map(params, |row| row.get(0))
        .map_err(sql)?
        .collect::<rusqlite::Result<_>>()
        .map_err(sql)
}

fn revoke_review(conn: &Connection, id: &str, now: i64, reason: &str) -> io::Result<()> {
    let data: String = conn
        .query_row(
            "SELECT recommendation FROM incidents WHERE id=?1",
            [id],
            |row| row.get(0),
        )
        .map_err(sql)?;
    let mut decision = value(&data).map_err(sql)?;
    withdraw_review(&mut decision);
    conn.execute("UPDATE incidents SET state='open',updated_utc=max(updated_utc,?2),recommendation=?3 WHERE id=?1",
        params![id, now, encode(&decision)?]).map_err(sql)?;
    history(
        conn,
        id,
        now,
        "INCIDENT_STATE_CHANGED",
        json!({"from":"awaiting_decision", "to":"open", "reason":reason}),
    )
}

fn withdraw_review(decision: &mut Value) {
    decision["candidate_review"] = json!(false);
    decision["recommendation"] = json!("RISK_REVIEW_INCIDENT");
    if let Some(actions) = decision["audit_plan"].as_array_mut() {
        actions.retain(|action| action != "await_decision");
    }
}

fn encode(value: &impl serde::Serialize) -> io::Result<String> {
    serde_json::to_string(value).map_err(io::Error::other)
}

fn value(data: &str) -> rusqlite::Result<Value> {
    serde_json::from_str(data).map_err(|_| rusqlite::Error::InvalidQuery)
}

pub fn active(conn: &Connection, directory: DirectoryId) -> io::Result<Option<String>> {
    conn.query_row(
        "SELECT i.id FROM incidents i JOIN incident_roots r ON r.incident=i.id
        WHERE r.directory=?1 AND i.state!='resolved' ORDER BY i.id DESC LIMIT 1",
        [directory.to_string()],
        |row| row.get(0),
    )
    .optional()
    .map_err(sql)
}

pub struct Registration<'a> {
    pub score: &'a Assessment,
    pub policy: &'a DetectionPolicy,
    pub decision: &'a Decision,
    pub gap: bool,
    pub reconciled: bool,
    pub content: &'a [super::content::Report],
}

pub struct Registered {
    pub id: String,
    pub changed: bool,
    pub leased: bool,
}

pub fn register(conn: &Connection, registration: Registration<'_>) -> io::Result<Registered> {
    let Registration {
        score,
        policy,
        decision,
        gap,
        reconciled,
        content,
    } = registration;
    let directory = score.directory.to_string();
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(sql)?;
    let own = active(&tx, score.directory)?;
    let shared = if own.is_none()
        && score.contextual
        && score.level >= Level::Suspicious
        && score.evidence[6].normalized_bp == Some(10_000)
        && score.evidence[2].normalized_bp.is_some_and(|bp| bp >= 5000)
    {
        tx.query_row(
            "SELECT id FROM incidents WHERE state!='resolved' AND updated_utc BETWEEN ?1 AND ?2
            AND json_extract(evidence,'$.assessment.evidence[2].normalized_bp')>=5000
            ORDER BY updated_utc DESC LIMIT 1",
            params![score.utc.saturating_sub(GROUP_MS), score.utc],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(sql)?
    } else {
        None
    };
    let previous = own.or(shared);
    let id = previous
        .clone()
        .unwrap_or_else(|| IncidentId::new().to_string());
    let feature_data = encode(&json!({"assessment":score,"content":content}))?;
    let revision_matches = !decision.candidate_review
        || effective(&tx, Some(score.directory)).is_ok_and(|(revision, current)| {
            revision == score.policy_version && current == *policy
        });
    let mut proposed = json!(decision);
    if !revision_matches {
        withdraw_review(&mut proposed);
    }
    let proposed = encode(&proposed)?;
    let can_review = decision.candidate_review && revision_matches;
    let level = encode(&score.level)?.trim_matches('"').to_owned();
    let target = if !score.incident_candidate
        || gap
        || score.incomplete
        || decision.content_analysis_pending
    {
        "investigating"
    } else if can_review {
        "awaiting_decision"
    } else {
        match score.level {
            Level::Critical | Level::High => "open",
            _ => "investigating",
        }
    };
    let mut changed = false;
    if previous.is_none() {
        tx.execute("INSERT INTO incidents(id,first_utc,updated_utc,state,level,peak,coverage,incomplete,affected,revision,policy,evidence,recommendation)
            VALUES(?1,?2,?2,'investigating',?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![id,score.utc,level,score.score,score.coverage,score.incomplete,score.windows[1].estimated_affected as i64,
                score.policy_version,encode(policy)?,feature_data,proposed]).map_err(sql)?;
        history(
            &tx,
            &id,
            score.utc,
            "INCIDENT_DETECTED",
            json!({"directory":directory,"phase":"investigating"}),
        )?;
        changed = true;
    }
    let (state, peak, was_incomplete): (String, u8, bool) = tx
        .query_row(
            "SELECT state,peak,incomplete FROM incidents WHERE id=?1",
            [&id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(sql)?;
    let transition = promote(&state, target);
    if transition != state {
        history(
            &tx,
            &id,
            score.utc,
            "INCIDENT_STATE_CHANGED",
            json!({"from":state,"to":transition,"wait_seconds":
                (transition=="awaiting_decision").then_some(policy.response.wait_seconds)}),
        )?;
        changed = true;
    }
    if score.incomplete && (previous.is_none() || !was_incomplete) {
        history(
            &tx,
            &id,
            score.utc,
            "INCIDENT_OBSERVATION_INCOMPLETE",
            json!({
                "telemetry":decision.telemetry_incomplete,"content_analysis":decision.content_analysis_incomplete,
                "reason":decision.content_analysis_reason
            }),
        )?;
    }
    tx.execute(
        "UPDATE incidents SET updated_utc=max(updated_utc,?2),state=?3,
        level=CASE WHEN ?5>=peak THEN ?4 ELSE level END,peak=max(peak,?5),coverage=?6,
        incomplete=incomplete OR ?7,affected=max(affected,?8),
        evidence=CASE WHEN ?5>=peak OR ?7 THEN ?9 ELSE evidence END,
        recommendation=?10
        WHERE id=?1 AND state!='resolved'",
        params![
            id,
            score.utc,
            transition,
            level,
            score.score,
            score.coverage,
            score.incomplete,
            score.windows[1].estimated_affected as i64,
            feature_data,
            proposed
        ],
    )
    .map_err(sql)?;
    let old_gap: Option<bool> = tx
        .query_row(
            "SELECT gap_pending FROM incident_roots WHERE incident=?1 AND directory=?2",
            params![id, directory],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    let onset = score.onset_utc.min(score.utc);
    let guard = decision.protect_previous && (!reconciled || score.incident_candidate);
    tx.execute(
        "INSERT INTO incident_roots(incident,directory,onset,last_utc,protect,gap_pending)
        VALUES(?1,?2,?3,?4,?5,?6)
        ON CONFLICT(incident,directory) DO UPDATE SET onset=min(onset,excluded.onset),
            last_utc=max(last_utc,excluded.last_utc),protect=protect OR excluded.protect,
            gap_pending=CASE WHEN ?7 THEN 0 ELSE gap_pending OR excluded.gap_pending END",
        params![
            id,
            directory,
            onset,
            score.utc,
            guard,
            gap && !reconciled,
            reconciled
        ],
    )
    .map_err(sql)?;
    if old_gap.is_none() {
        history(
            &tx,
            &id,
            score.utc,
            "INCIDENT_DIRECTORY_LINKED",
            json!({"directory":directory}),
        )?;
    }
    if gap && old_gap != Some(true) {
        history(
            &tx,
            &id,
            score.utc,
            "OBSERVATION_GAP",
            json!({"history_complete":false,"reconciled":reconciled}),
        )?;
    }
    if reconciled && (gap || old_gap == Some(true)) {
        history(
            &tx,
            &id,
            score.utc,
            "INDEX_RECONCILED",
            json!({"history_complete":false}),
        )?;
    }
    let leased = if guard {
        let candidate:Option<String>=tx.query_row("SELECT s.id FROM snapshots s JOIN incident_roots r
            ON r.directory=s.directory_id AND r.incident=?1 WHERE s.directory_id=?2 AND s.state='completed'
            AND s.created_utc_ms<r.onset AND s.integrity!='damaged' AND s.risk_suspect=0
            ORDER BY s.created_utc_ms DESC,s.id DESC LIMIT 1",params![id,directory],|row|row.get(0)).optional().map_err(sql)?;
        let mut found = false;
        if let Some(snapshot) = candidate {
            found = true;
            if tx
                .execute(
                    "INSERT OR IGNORE INTO incident_points VALUES(?1,?2,?3,'previous',1)",
                    params![id, snapshot, directory],
                )
                .map_err(sql)?
                == 1
            {
                history(
                    &tx,
                    &id,
                    score.utc,
                    "INCIDENT_PREVIOUS_POINT_PROTECTED",
                    json!({"snapshot":snapshot}),
                )?;
            }
            tx.execute("UPDATE incident_points SET leased=1 WHERE incident=?1 AND snapshot=?2 AND relation='previous'",params![id,snapshot]).map_err(sql)?;
        } else if old_gap.is_none() || changed {
            history(&tx, &id, score.utc, "INCIDENT_NO_PREVIOUS_POINT", json!({}))?;
        }
        found
    } else {
        false
    };
    if reconciled && !score.incident_candidate {
        tx.execute(
            "UPDATE incident_points SET leased=0 WHERE incident=?1 AND directory=?2",
            params![id, directory],
        )
        .map_err(sql)?;
        tx.execute(
            "UPDATE incident_roots SET protect=0 WHERE incident=?1 AND directory=?2",
            params![id, directory],
        )
        .map_err(sql)?;
    }
    if decision.mark_later {
        let updated = tx
            .execute(
                "UPDATE snapshots SET risk_suspect=1 WHERE directory_id=?1 AND created_utc_ms>=?2
            AND state IN ('completed','partial') AND risk_suspect=0",
                params![directory, onset],
            )
            .map_err(sql)?;
        tx.execute(
            "INSERT OR IGNORE INTO incident_points(incident,snapshot,directory,relation,leased)
            SELECT ?1,id,?2,'later',0 FROM snapshots WHERE directory_id=?2 AND created_utc_ms>=?3
            AND state IN ('completed','partial') ORDER BY id DESC LIMIT 128",
            params![id, directory, onset],
        )
        .map_err(sql)?;
        if updated != 0 {
            history(
                &tx,
                &id,
                score.utc,
                "INCIDENT_LATER_POINTS_MARKED",
                json!({"count":updated}),
            )?;
        }
    }
    if decision.notify && (changed || score.score > peak) {
        history(
            &tx,
            &id,
            score.utc,
            "INCIDENT_NOTIFICATION_JOURNALED",
            json!({"level":level}),
        )?;
    }
    if can_review && changed {
        history(
            &tx,
            &id,
            score.utc,
            "RECOVERY_REVIEW_REQUIRED",
            json!({
                "candidate":leased,"automatic_write":false,"containment_confirmed":false,"conditions":policy.response
            }),
        )?;
    }
    tx.commit().map_err(sql)?;
    Ok(Registered {
        id,
        changed,
        leased,
    })
}

fn promote<'a>(from: &'a str, to: &'a str) -> &'a str {
    match (from, to) {
        ("investigating", "open" | "awaiting_decision") | ("open", "awaiting_decision") => to,
        ("awaiting_decision", "investigating" | "open") => "open",
        _ => from,
    }
}

fn history(conn: &Connection, id: &str, utc: i64, code: &str, detail: Value) -> io::Result<()> {
    conn.execute(
        "INSERT INTO incident_history(incident,utc,code,detail) VALUES(?1,?2,?3,?4)",
        params![id, utc, code, encode(&detail)?],
    )
    .map_err(sql)?;
    conn.execute("DELETE FROM incident_history WHERE incident=?1
        AND seq NOT IN (SELECT seq FROM incident_history WHERE incident=?1 ORDER BY seq DESC LIMIT ?2)
        AND seq!=(SELECT min(seq) FROM incident_history WHERE incident=?1)
        AND code NOT IN ('INCIDENT_RECOVERY_REFUSED','INCIDENT_RECOVERY_APPROVED')
        AND seq!=coalesce((SELECT max(seq) FROM incident_history WHERE incident=?1
            AND code='INCIDENT_STATE_CHANGED' AND json_extract(detail,'$.to')='awaiting_decision'),-1)",
        params![id,HISTORY_PER_INCIDENT-1]).map_err(sql)?;
    Ok(())
}

pub fn mark_snapshot(
    tx: &Transaction<'_>,
    snapshot: &str,
    directory: DirectoryId,
) -> io::Result<()> {
    let inserted=tx.execute("INSERT OR IGNORE INTO incident_points(incident,snapshot,directory,relation,leased)
        SELECT i.id,s.id,r.directory,'later',0 FROM snapshots s JOIN incident_roots r ON s.directory_id=r.directory
        JOIN incidents i ON i.id=r.incident WHERE s.id=?1 AND r.directory=?2 AND i.state IN ('open','awaiting_decision')
        AND r.protect=1 AND s.created_utc_ms>=r.onset",params![snapshot,directory.to_string()]).map_err(sql)?;
    if inserted > 0 {
        tx.execute(
            "UPDATE snapshots SET risk_suspect=1 WHERE id=?1",
            [snapshot],
        )
        .map_err(sql)?;
    }
    Ok(())
}

pub fn resolve(
    conn: &Connection,
    id: IncidentId,
    outcome: ReviewOutcome,
    utc: i64,
) -> io::Result<()> {
    let id = id.to_string();
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(sql)?;
    let state = tx
        .query_row("SELECT state FROM incidents WHERE id=?1", [&id], |r| {
            r.get::<_, String>(0)
        })
        .optional()
        .map_err(sql)?
        .ok_or(io::ErrorKind::NotFound)?;
    if state == "resolved" {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let pending: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM incident_roots WHERE incident=?1 AND gap_pending=1)",
            [&id],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if pending {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    tx.execute(
        "UPDATE incidents SET state='resolved',result=?2,resolved_utc=?3 WHERE id=?1",
        params![id, encode(&outcome)?, utc],
    )
    .map_err(sql)?;
    tx.execute(
        "UPDATE incident_points SET leased=0 WHERE incident=?1",
        [&id],
    )
    .map_err(sql)?;
    history(
        &tx,
        &id,
        utc,
        "INCIDENT_ADMIN_REVIEW",
        json!({"from":state,"to":"resolved","outcome":outcome}),
    )?;
    tx.commit().map_err(sql)
}

pub fn refuse_recovery(conn: &Connection, id: IncidentId, utc: i64) -> io::Result<()> {
    let id = id.to_string();
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(sql)?;
    let state: String = tx
        .query_row("SELECT state FROM incidents WHERE id=?1", [&id], |row| {
            row.get(0)
        })
        .optional()
        .map_err(sql)?
        .ok_or(io::ErrorKind::NotFound)?;
    if state == "resolved" {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let decision: Option<String> = tx.query_row("SELECT code FROM incident_history WHERE incident=?1 AND code IN ('INCIDENT_RECOVERY_REFUSED','INCIDENT_RECOVERY_APPROVED') LIMIT 1", [&id], |row| row.get(0)).optional().map_err(sql)?;
    if decision.as_deref() == Some("INCIDENT_RECOVERY_APPROVED") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if decision.is_none() {
        history(
            &tx,
            &id,
            utc,
            "INCIDENT_RECOVERY_REFUSED",
            json!({"source":"administrator"}),
        )?;
    }
    tx.commit().map_err(sql)
}

pub fn approve_recovery(
    tx: &Transaction<'_>,
    incident: IncidentId,
    plan: &str,
    utc: i64,
) -> io::Result<()> {
    let id = incident.to_string();
    // Check the reviewed plan against durable, still-held pre-incident evidence
    // while holding the same write transaction that makes it runnable.
    let permitted: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM recovery_jobs j
         JOIN incident_points p ON p.incident=?1 AND p.directory=j.directory_id AND p.snapshot=json_extract(j.source,'$.id')
         JOIN incidents i ON i.id=p.incident JOIN snapshots s ON s.id=p.snapshot
         WHERE j.id=?2 AND j.state='pending' AND json_extract(j.source,'$.type')='snapshot'
           AND json_array_length(j.source,'$.paths')>0 AND p.relation='previous' AND p.leased=1
           AND i.state IN ('open','awaiting_decision') AND s.state='completed' AND s.integrity!='damaged' AND s.risk_suspect=0
           AND NOT EXISTS(SELECT 1 FROM incident_history h WHERE h.incident=i.id
                       AND h.code IN ('INCIDENT_RECOVERY_REFUSED','INCIDENT_RECOVERY_APPROVED')))",
        params![id,plan], |row| row.get(0),
    ).map_err(sql)?;
    if !permitted {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    history(
        tx,
        &id,
        utc,
        "INCIDENT_RECOVERY_APPROVED",
        json!({"plan":plan,"source":"administrator"}),
    )
}

pub fn rotate(conn: &Connection, now: i64, days: u16) -> io::Result<()> {
    conn.execute(
        "DELETE FROM incidents WHERE id IN (SELECT id FROM incidents
        WHERE state='resolved' AND resolved_utc<?1 ORDER BY id LIMIT 64)",
        [now.saturating_sub(i64::from(days) * 24 * HOUR_MS)],
    )
    .map_err(sql)?;
    Ok(())
}

const INCIDENT_LIST: &str = "SELECT id,first_utc,updated_utc,state,level,peak,coverage,incomplete,affected,revision,result FROM incidents";

pub fn list(conn: &Connection, unresolved: bool, page: &Page) -> io::Result<Value> {
    browser::select(
        conn,
        &format!(
            "{INCIDENT_LIST} WHERE (?1=0 OR state!='resolved') ORDER BY id DESC LIMIT ?2 OFFSET ?3"
        ),
        params![unresolved, browser::limit(page)?, page.offset],
        page,
        incident_row,
    )
}

fn incident_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(
        json!({"id":r.get::<_,String>(0)?,"first_utc":r.get::<_,i64>(1)?,"updated_utc":r.get::<_,i64>(2)?,
        "state":r.get::<_,String>(3)?,"level":r.get::<_,String>(4)?,"peak_score":r.get::<_,u8>(5)?,"coverage":r.get::<_,u8>(6)?,
        "incomplete":r.get::<_,bool>(7)?,"affected":r.get::<_,i64>(8)?,"policy_version":r.get::<_,i64>(9)?,
        "result":r.get::<_,Option<String>>(10)?.as_deref().map(value).transpose()?}),
    )
}

pub fn filtered(conn: &Connection, filter: &fortress_ipc::IncidentFilter) -> io::Result<Value> {
    if filter.state.as_ref().is_some_and(|value| value.len() > 30)
        || filter.level.as_ref().is_some_and(|value| value.len() > 30)
        || matches!((filter.earliest, filter.latest), (Some(a), Some(b)) if a > b)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    browser::select(
        conn,
        &format!(
            "{INCIDENT_LIST} WHERE (?1 IS NULL OR state=?1 OR (?1='active' AND state!='resolved'))
         AND (?2 IS NULL OR level=?2) AND (?3 IS NULL OR EXISTS(
          SELECT 1 FROM incident_roots r WHERE r.incident=incidents.id AND r.directory=?3))
         AND (?4 IS NULL OR first_utc>=?4) AND (?5 IS NULL OR first_utc<=?5)
         ORDER BY first_utc DESC,id DESC LIMIT ?6 OFFSET ?7"
        ),
        params![
            filter.state,
            filter.level,
            filter.directory.map(|id| id.to_string()),
            filter.earliest,
            filter.latest,
            browser::limit(&filter.page)?,
            filter.page.offset
        ],
        &filter.page,
        incident_row,
    )
}

pub fn info(conn: &Connection, id: IncidentId) -> io::Result<Value> {
    let id = id.to_string();
    let mut item = conn
        .query_row(&format!("{INCIDENT_LIST} WHERE id=?1"), [&id], incident_row)
        .optional()
        .map_err(sql)?
        .ok_or(io::ErrorKind::NotFound)?;
    let (evidence, decision, policy) = conn
        .query_row(
            "SELECT evidence,recommendation,policy FROM incidents WHERE id=?1",
            [&id],
            |r| {
                Ok((
                    value(&r.get::<_, String>(0)?)?,
                    value(&r.get::<_, String>(1)?)?,
                    value(&r.get::<_, String>(2)?)?,
                ))
            },
        )
        .map_err(sql)?;
    let mut stmt = conn
        .prepare_cached(
            "SELECT directory,onset,protect,gap_pending FROM incident_roots
        WHERE incident=?1 ORDER BY directory LIMIT 16",
        )
        .map_err(sql)?;
    let roots = stmt
        .query_map([&id], |r| {
            Ok(
                json!({"directory":r.get::<_,String>(0)?,"onset":r.get::<_,i64>(1)?,
        "protection_requested":r.get::<_,bool>(2)?,"gap_pending":r.get::<_,bool>(3)?}),
            )
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    item["directories"] = json!(roots);
    item["evidence"] = evidence;
    item["decision"] = decision;
    if item["incomplete"] == true {
        item["decision"]["confidence"] = json!("insufficient");
    }
    let (decision_started, refused, approved): (Option<i64>, bool, Option<String>) = conn.query_row(
        "SELECT max(CASE WHEN code='INCIDENT_STATE_CHANGED' AND json_extract(detail,'$.to')='awaiting_decision' THEN utc END),
                coalesce(max(code='INCIDENT_RECOVERY_REFUSED'),0),
                max(CASE WHEN code='INCIDENT_RECOVERY_APPROVED' THEN json_extract(detail,'$.plan') END)
         FROM incident_history WHERE incident=?1", [&id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).map_err(sql)?;
    let review_wait: Option<i64> = conn
        .query_row(
            "SELECT json_extract(detail,'$.wait_seconds')
        FROM incident_history WHERE incident=?1 AND code='INCIDENT_STATE_CHANGED'
        AND json_extract(detail,'$.to')='awaiting_decision' ORDER BY seq DESC LIMIT 1",
            [&id],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?
        .flatten();
    let wait = review_wait
        .or_else(|| policy["response"]["wait_seconds"].as_i64())
        .unwrap_or(60);
    let awaiting =
        item["state"] == "awaiting_decision" && item["decision"]["candidate_review"] == true;
    let deadline = decision_started
        .filter(|_| awaiting)
        .map(|started| started.saturating_add(wait.saturating_mul(1000)));
    let mut auto_blockers = vec![
        "NO_VERIFIED_CONTAINMENT",
        "NO_FRESH_OBJECT_INTEGRITY_PROOF",
        "NO_VERIFIED_AUTOMATIC_PLAN",
        "NO_FRESH_CONFLICT_OR_SCOPE_CHECK",
        "NO_VERIFIED_COMPLETE_FILE_COVERAGE",
    ];
    let mut permitted = false;
    if let [root] = roots.as_slice()
        && let Some(directory) = root["directory"]
            .as_str()
            .and_then(|value| value.parse().ok())
    {
        if let Ok((_, current)) = effective(conn, Some(directory)) {
            permitted = current.response.allow_automatic_recovery
                && policy["response"]["allow_automatic_recovery"] == true;
            if item["peak"].as_u64().unwrap_or(0) < u64::from(current.response.minimum_score) {
                auto_blockers.push("RISK_BELOW_AUTOMATIC_RECOVERY_THRESHOLD");
            }
        } else {
            auto_blockers.push("CURRENT_RECOVERY_POLICY_UNAVAILABLE");
        }
        if root["gap_pending"] == true {
            auto_blockers.push("RECONCILIATION_PENDING");
        }
    } else {
        auto_blockers.push("UNVERIFIED_SINGLE_DIRECTORY_SCOPE");
    }
    if !permitted {
        auto_blockers.push("AUTOMATIC_RECOVERY_NOT_AUTHORIZED");
    }
    if item["decision"]["confidence"] != "corroborated" || item["incomplete"] == true {
        auto_blockers.push("INSUFFICIENT_DECISION_CONFIDENCE");
    }
    if item["incomplete"] == true {
        auto_blockers.push("INCOMPLETE_INCIDENT_OBSERVATION");
    }
    if item["decision"]["content_analysis_incomplete"] == true
        || item["decision"]["content_analysis_pending"] == true
    {
        auto_blockers.push("INCOMPLETE_CONTENT_ANALYSIS");
    }
    if approved.is_some() || refused || !awaiting {
        auto_blockers.push("INCIDENT_NOT_AWAITING_AUTOMATIC_DECISION");
    }
    let now = super::now();
    if deadline.is_none_or(|deadline| now < deadline) {
        auto_blockers.push("MANUAL_DECISION_DEADLINE_NOT_REACHED");
    }
    let previous: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM incident_points p JOIN snapshots s ON s.id=p.snapshot
         WHERE p.incident=?1 AND p.relation='previous' AND p.leased=1
           AND s.state='completed' AND s.integrity!='damaged' AND s.risk_suspect=0)",
            [&id],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if !previous {
        auto_blockers.push("NO_HELD_PREVIOUS_SNAPSHOT");
    }
    item["recovery_review"] = json!({
        "state": if item["state"] == "resolved" { "closed" } else if approved.is_some() { "manual_approved" } else if refused { "refused" } else if let Some(deadline) = deadline {
            if now >= deadline { "expired_waiting_for_manual_decision" } else { "awaiting_decision" }
        } else { "not_requested" },
        "deadline_utc":deadline,"approved_plan":approved,"confirmed_containment":false,"automatic_recovery":false,
        "automatic_preflight":{"eligible":false,"allowed_by_policy":permitted,"held_candidate":previous,"blockers":auto_blockers},
    });
    item["policy"] = policy;
    Ok(item)
}

pub fn actions(conn: &Connection, id: IncidentId, page: &Page) -> io::Result<Value> {
    browser::select(
        conn,
        "SELECT seq,utc,code,detail FROM incident_history WHERE incident=?1
        ORDER BY seq DESC LIMIT ?2 OFFSET ?3",
        params![id.to_string(), browser::limit(page)?, page.offset],
        page,
        |r| {
            Ok(
                json!({"sequence":r.get::<_,i64>(0)?,"utc":r.get::<_,i64>(1)?,"code":r.get::<_,String>(2)?,
        "result":value(&r.get::<_,String>(3)?)?}),
            )
        },
    )
}

pub fn versions(conn: &Connection, id: IncidentId, page: &Page) -> io::Result<Value> {
    browser::select(conn,"SELECT p.snapshot,p.directory,p.relation,p.leased,e.path,e.version_id,o.state,s.integrity
        FROM incident_points p JOIN snapshots s ON s.id=p.snapshot
        LEFT JOIN snapshot_entries e ON e.snapshot_id=p.snapshot
        LEFT JOIN file_versions v ON v.id=e.version_id LEFT JOIN storage_objects o ON o.id=v.object_id
        WHERE p.incident=?1 AND (e.version_id IS NOT NULL OR s.files=0)
        ORDER BY p.snapshot DESC,e.path LIMIT ?2 OFFSET ?3",
        params![id.to_string(),browser::limit(page)?,page.offset],page,
        |r|Ok(json!({"snapshot":r.get::<_,String>(0)?,"directory":r.get::<_,String>(1)?,
        "relation":r.get::<_,String>(2)?,"retention_protected":r.get::<_,bool>(3)?,
        "path":r.get::<_,Option<String>>(4)?,"version":r.get::<_,Option<String>>(5)?,
        "object_state":r.get::<_,Option<String>>(6)?,"snapshot_integrity":r.get::<_,String>(7)?})))
}

pub fn policies(conn: &Connection, page: &Page) -> io::Result<Value> {
    browser::select(conn,"SELECT scope,revision,updated_utc FROM risk_policies
        UNION ALL SELECT 'global',1,0 WHERE NOT EXISTS(SELECT 1 FROM risk_policies WHERE scope='global')
        ORDER BY 1 LIMIT ?1 OFFSET ?2",params![browser::limit(page)?,page.offset],page,
        |r|Ok(json!({"scope":r.get::<_,String>(0)?,"version":r.get::<_,i64>(1)?,"updated_utc":r.get::<_,i64>(2)?})))
}
