use std::sync::Arc;

use rusqlite::TransactionBehavior::Immediate;
use serde::Deserialize;

use super::*;

#[cfg(test)]
#[path = "trusted_launch_tests.rs"]
mod tests;

const MAX_HANDOFF_SECONDS: u64 = 5;

pub(crate) fn handoff_budget(launch: &Launch) -> Duration {
    Duration::from_secs(
        launch
            .manifest
            .spec
            .timeout_seconds
            .min(MAX_HANDOFF_SECONDS),
    )
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TrustedTrigger {
    Schedule,
    Manual,
}

#[derive(Clone, PartialEq, Eq)]
struct TrustedLaunchIdentity {
    instance_id: String,
    workload_id: String,
    revision_id: String,
    execution_id: String,
    attempt_id: String,
    trigger: TrustedTrigger,
    payload_sha256: String,
}

pub(crate) struct PendingTrustedLaunch {
    identity: TrustedLaunchIdentity,
    requested_at_us: i64,
    expires_at_us: i64,
    incarnation: Arc<()>,
    trusted_pid: Option<u32>,
}

// The eventual adapter may construct this only after checking the exact live
// direct child, sender and channel. Storage checks its receipt, not OS identity.
struct VerifiedNativeClaim<'a> {
    pending: &'a PendingTrustedLaunch,
    identity: &'a TrustedLaunchIdentity,
    pid: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ClaimDecision {
    Fresh,
    Denied,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeReceipt {
    pid: u32,
    #[serde(rename = "launchNonce")]
    _legacy_nonce: String,
}

struct EligibleAttempt {
    identity: TrustedLaunchIdentity,
    timeout_us: i64,
    receipt: Option<String>,
    started_at_us: Option<i64>,
}

fn eligible_attempt(
    tx: &Transaction<'_>,
    attempt: &str,
    execution: &str,
    attempt_state: &str,
    execution_state: &str,
) -> Result<Option<EligibleAttempt>> {
    let candidate = tx.query_row(
        "SELECT instance.value,e.workload_id,e.revision_id,e.trigger_kind,r.spec_json,
                a.external_handle_json,a.started_at_us,w.kind
         FROM attempts a JOIN executions e ON e.id=a.execution_id
         JOIN workloads w ON w.id=e.workload_id AND w.current_revision_id=e.revision_id
         JOIN workload_revisions r ON r.workload_id=w.id AND r.id=e.revision_id
         JOIN runtime_settings instance ON instance.key='instance_id'
         JOIN runtime_settings restore ON restore.key='restore_required' AND restore.value='false'
         WHERE a.id=?1 AND e.id=?2 AND a.state=?3 AND e.state=?4
           AND a.executor_kind='process' AND a.attempt_index=1 AND a.cancel_requested=0
           AND w.source_kind='FILE'
           AND ((e.trigger_kind='SCHEDULE' AND e.occurrence_id IS NOT NULL AND w.kind='scheduled_job')
             OR (e.trigger_kind='MANUAL' AND e.occurrence_id IS NULL AND w.kind IN('scheduled_job','one_shot_job')))",
        params![attempt, execution, attempt_state, execution_state],
        |row| Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get(5)?,
            row.get(6)?,
            row.get::<_, String>(7)?,
        )),
    ).optional()?;
    let Some((instance_id, workload_id, revision_id, trigger, doc, receipt, started_at_us, kind)) =
        candidate
    else {
        return Ok(None);
    };
    let Ok(manifest) = Manifest::parse(&doc) else {
        return Ok(None);
    };
    if manifest.storage_kind() != kind {
        return Ok(None);
    }
    let Some(opt_in) = manifest.spec.execution.trusted_launch else {
        return Ok(None);
    };
    let timeout_us = (manifest.spec.timeout_seconds.min(MAX_HANDOFF_SECONDS) as i64) * 1_000_000;
    let trigger = match trigger.as_str() {
        "SCHEDULE" => TrustedTrigger::Schedule,
        "MANUAL" => TrustedTrigger::Manual,
        _ => return Ok(None),
    };
    Ok(Some(EligibleAttempt {
        identity: TrustedLaunchIdentity {
            instance_id,
            workload_id,
            revision_id,
            execution_id: execution.into(),
            attempt_id: attempt.into(),
            trigger,
            payload_sha256: opt_in.payload_sha256,
        },
        timeout_us,
        receipt,
        started_at_us,
    }))
}

impl PendingTrustedLaunch {
    pub(crate) fn valid_at(&self, now_us: i64) -> bool {
        (self.requested_at_us..self.expires_at_us).contains(&now_us)
    }

    pub(crate) fn expires_at_us(&self) -> i64 {
        self.expires_at_us
    }

    pub(crate) fn wire_identity(&self) -> Result<Vec<u8>> {
        let identity = &self.identity;
        serde_json::to_vec(&(
            &identity.instance_id,
            &identity.workload_id,
            &identity.revision_id,
            &identity.execution_id,
            &identity.attempt_id,
            match identity.trigger {
                TrustedTrigger::Manual => "MANUAL",
                TrustedTrigger::Schedule => "SCHEDULE",
            },
            &identity.payload_sha256,
        ))
        .map_err(|_| Error::new("START_REJECTED", "Cannot encode trusted launch identity"))
    }
}

impl Store {
    pub(crate) fn consume_verified_child(
        &mut self,
        pending: &PendingTrustedLaunch,
        pid: u32,
        clock: impl Fn() -> Option<i64>,
    ) -> Result<ClaimDecision> {
        // This scheduler call must not spend the handoff window waiting for another writer.
        let timeout: u32 = self
            .connection
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))?;
        let result = match self.connection.busy_timeout(Duration::ZERO) {
            Ok(()) => self.consume_with_clock(
                &VerifiedNativeClaim {
                    pending,
                    identity: &pending.identity,
                    pid,
                },
                clock,
                true,
            ),
            Err(error) => Err(error.into()),
        };
        self.connection
            .busy_timeout(Duration::from_millis(u64::from(timeout)))?;
        result
    }

    fn trusted_restore_marker(&self) -> Result<bool> {
        match self
            .directory
            .join("restore-required.json")
            .symlink_metadata()
        {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(Error::new(
                "RESTORE_REQUIRED",
                "Cannot verify restore quarantine state",
            )),
        }
    }

    pub(crate) fn for_stale_trusted_route(&self, mut retire: impl FnMut(&str)) -> Result<()> {
        if self.trusted_restore_marker()?
            || self.setting("restore_required")?.as_deref() != Some("false")
        {
            return Ok(());
        }
        let mut query = self.connection.prepare(
            "SELECT c.route_binding FROM trusted_launch_claims c JOIN attempts a ON a.id=c.attempt_id
             WHERE a.state='UNKNOWN' AND c.consumed_at_us IS NULL AND c.route_binding IS NOT NULL",
        )?;
        let mut routes = query.query([])?;
        while let Some(row) = routes.next()? {
            retire(&row.get::<_, String>(0)?);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn start_trusted_requested(
        &mut self,
        launch: &Launch,
        now_us: i64,
    ) -> Result<PendingTrustedLaunch> {
        self.start_trusted_requested_with_route(launch, now_us, None)
    }

    pub(crate) fn start_trusted_requested_with_route(
        &mut self,
        launch: &Launch,
        now_us: i64,
        route_binding: Option<&str>,
    ) -> Result<PendingTrustedLaunch> {
        let denied = || Error::new("STATE_CONFLICT", "Attempt cannot request a trusted start");
        if now_us < 0 || self.trusted_restore_marker()? {
            return Err(denied());
        }
        let tx = self.connection.transaction_with_behavior(Immediate)?;
        let attempt = eligible_attempt(
            &tx,
            &launch.attempt_id,
            &launch.execution_id,
            "LAUNCH_INTENT_RECORDED",
            "CREATED",
        )?
        .ok_or_else(denied)?;
        let expires_at_us = now_us.checked_add(attempt.timeout_us).ok_or_else(denied)?;
        let changed = tx.execute(
            "UPDATE attempts SET state='START_REQUESTED' WHERE id=?1 AND state='LAUNCH_INTENT_RECORDED'",
            [&attempt.identity.attempt_id],
        )?;
        if changed != 1 {
            return Err(denied());
        }
        tx.execute(
            "INSERT INTO trusted_launch_claims(attempt_id,payload_sha256,requested_at_us,expires_at_us,route_binding)
             VALUES(?1,?2,?3,?4,?5)",
            params![attempt.identity.attempt_id, attempt.identity.payload_sha256, now_us, expires_at_us, route_binding],
        )?;
        audit(
            &tx,
            "execution.start_requested",
            &attempt.identity.attempt_id,
            now_us,
        )?;
        tx.commit()?;
        Ok(PendingTrustedLaunch {
            identity: attempt.identity,
            requested_at_us: now_us,
            expires_at_us,
            incarnation: Arc::clone(&self.trusted_incarnation),
            trusted_pid: None,
        })
    }

    pub(crate) fn trusted_running(
        &mut self,
        launch: &Launch,
        pending: &mut PendingTrustedLaunch,
        pid: u32,
        now_us: i64,
    ) -> Result<()> {
        let denied = || Error::new("STATE_CONFLICT", "Attempt cannot accept a trusted receipt");
        if !Arc::ptr_eq(&self.trusted_incarnation, &pending.incarnation)
            || pending.trusted_pid.is_some()
            || pid == 0
            || i32::try_from(pid).is_err()
            || !(pending.requested_at_us..pending.expires_at_us).contains(&now_us)
            || self.trusted_restore_marker()?
        {
            return Err(denied());
        }
        let tx = self.connection.transaction_with_behavior(Immediate)?;
        let attempt = eligible_attempt(
            &tx,
            &launch.attempt_id,
            &launch.execution_id,
            "START_REQUESTED",
            "CREATED",
        )?
        .ok_or_else(denied)?;
        if attempt.identity != pending.identity {
            return Err(denied());
        }
        Self::persist_running(
            &tx,
            launch,
            &Self::native_handle(launch, pid),
            now_us,
            false,
        )?;
        tx.commit()?;
        self.observe_running(launch, now_us)?;
        pending.trusted_pid = Some(pid);
        Ok(())
    }

    #[cfg(test)]
    fn consume_trusted_launch(
        &mut self,
        claim: &VerifiedNativeClaim<'_>,
        now_us: i64,
    ) -> Result<ClaimDecision> {
        self.consume_with_clock(claim, || Some(now_us), false)
    }

    fn consume_with_clock(
        &mut self,
        claim: &VerifiedNativeClaim<'_>,
        clock: impl Fn() -> Option<i64>,
        refuse_contention: bool,
    ) -> Result<ClaimDecision> {
        let pending = claim.pending;
        let unexpired_now = || clock().filter(|at| pending.valid_at(*at));
        if !Arc::ptr_eq(&self.trusted_incarnation, &pending.incarnation)
            || claim.identity != &pending.identity
            || pending.trusted_pid != Some(claim.pid)
            || unexpired_now().is_none()
            || self.trusted_restore_marker()?
        {
            return Ok(ClaimDecision::Denied);
        }
        let key = claim.identity;
        let tx = match self.connection.transaction_with_behavior(Immediate) {
            Ok(tx) => tx,
            Err(rusqlite::Error::SqliteFailure(error, _))
                if refuse_contention
                    && matches!(
                        error.code,
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                    ) =>
            {
                // No transaction was acquired and no claim statement ran.
                return Ok(ClaimDecision::Denied);
            }
            Err(error) => return Err(error.into()),
        };
        let Some(attempt) = eligible_attempt(
            &tx,
            &key.attempt_id,
            &key.execution_id,
            "RUNNING",
            "RUNNING",
        )?
        else {
            return Ok(ClaimDecision::Denied);
        };
        let receipt_matches = attempt
            .receipt
            .as_deref()
            .and_then(|json| serde_json::from_str::<NativeReceipt>(json).ok())
            .is_some_and(|receipt| receipt.pid == claim.pid);
        let Some(now_us) = unexpired_now() else {
            return Ok(ClaimDecision::Denied);
        };
        if &attempt.identity != key
            || !receipt_matches
            || !attempt
                .started_at_us
                .is_some_and(|at| (pending.requested_at_us..=now_us).contains(&at))
        {
            return Ok(ClaimDecision::Denied);
        }
        let changed = tx.execute(
            "UPDATE trusted_launch_claims SET consumed_at_us=?1
             WHERE attempt_id=?2 AND payload_sha256=?3 AND requested_at_us=?4 AND expires_at_us=?5
               AND consumed_at_us IS NULL AND requested_at_us<=?1 AND ?1<expires_at_us",
            params![
                now_us,
                key.attempt_id,
                key.payload_sha256,
                pending.requested_at_us,
                pending.expires_at_us
            ],
        )?;
        if changed != 1 {
            return Ok(ClaimDecision::Denied);
        }
        if unexpired_now().is_none() {
            tx.rollback()?;
            return Ok(ClaimDecision::Denied);
        }
        // Synchronous commit can finish late; the daemon still rechecks the window before ACK.
        tx.commit()?;
        Ok(ClaimDecision::Fresh)
    }
}
