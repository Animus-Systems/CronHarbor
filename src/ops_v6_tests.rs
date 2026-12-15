use super::*;
use crate::{
    application::execute,
    config::Manifest,
    contracts::AppCommand,
    now_us,
    store::{SCHEMA_VERSION, Store, trusted_launch::ClaimDecision},
};
use rusqlite::params;

const EVIDENCE: &str = "fixture owner stopped; cutoff and instance verified";
const SECOND: i64 = 1_000_000;

#[test]
fn unsupported_platform_refuses_retained_trusted_revision_before_replacement() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("source");
    let target = scratch.path().join("target");
    let mut store = Store::open(&source).unwrap();
    let instance = store.instance_id().unwrap();
    let mut manifest = Manifest::parse(include_str!("../examples/hello.yaml")).unwrap();
    store.apply(&manifest, now_us()).unwrap();
    let legacy = backup_read_only(&source, "legacy", &instance).unwrap();
    manifest.spec.execution.trusted_launch = Some(crate::config::TrustedLaunchOptIn {
        version: 1,
        payload_sha256: "a".repeat(64),
    });
    store.apply(&manifest, now_us()).unwrap();
    manifest.spec.execution.trusted_launch = None;
    store.apply(&manifest, now_us()).unwrap();
    let trusted = backup_read_only(&source, "trusted", &instance).unwrap();
    let target_id = Store::open(&target).unwrap().instance_id().unwrap();
    let before = fs::read(target.join("state.db")).unwrap();
    let restore_without_linux =
        |path: &str| restore_for_platform(&target, Path::new(path), None, EVIDENCE, true, false);
    assert!(restore_without_linux(&trusted.path).is_err_and(|e| e.code == "SCHEMA_UNSUPPORTED"));
    assert_eq!(fs::read(target.join("state.db")).unwrap(), before);
    assert!(!target.join("restore-required.json").exists());
    assert_eq!(
        Store::open(&target).unwrap().instance_id().unwrap(),
        target_id
    );
    assert!(
        restore_without_linux(&legacy.path).is_ok(),
        "ordinary v6 data remains portable"
    );
}

#[test]
fn public_restore_resumes_typed_trusted_schedule_after_quarantine() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("source");
    let mut store = Store::open(&source).unwrap();
    let start = now_us() - 3 * SECOND;
    let config = include_str!("../examples/hello.yaml")
        .replace(
            "type: cron",
            &format!("type: interval\n    intervalSeconds: 1\n    anchorAtUs: {start}"),
        )
        .replace(
            "adapter: process",
            &format!(
                "adapter: process\n    trustedLaunch: {{version: 1, payloadSha256: '{}'}}",
                "a".repeat(64)
            ),
        );
    let schedule = Manifest::parse(&config).unwrap();
    store.apply(&schedule, start).unwrap();
    let sealed = backup_read_only(&source, "trusted", &store.instance_id().unwrap()).unwrap();
    assert_eq!(sealed.manifest.schema_version, 6);
    let cutoff = schedule.next_after(sealed.manifest.backup_at_us).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while now_us() < cutoff {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    let target = scratch.path().join("target");
    restore(
        &target,
        Path::new(&sealed.path),
        Some(cutoff),
        EVIDENCE,
        false,
    )
    .unwrap();
    let mut restored = Store::open(&target).unwrap();
    assert!(restored.paused().unwrap());
    assert!(restored.claim_due(cutoff).unwrap().is_none());
    restored
        .restore_resume(cutoff, EVIDENCE, "local-owner")
        .unwrap();
    assert!(restored.claim_due(cutoff).unwrap().is_none());
    let next = restored.claim_due(cutoff + SECOND).unwrap().unwrap();
    assert_eq!(next.due_at_us, cutoff + SECOND);
    restored
        .start_trusted_requested(&next, cutoff + SECOND)
        .unwrap();
}

#[test]
fn forward_restore_preserves_spent_manual_claim_and_quarantines_legacy_schedule() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("source");
    let mut store = Store::open_v5_fixture(&source).unwrap();
    let instance = store.instance_id().unwrap();
    let start = now_us() - 3 * SECOND;
    let mut schedule = Manifest::parse(include_str!("../examples/hello.yaml")).unwrap();
    schedule.spec.schedule.r#type = "interval".into();
    schedule.spec.schedule.interval_seconds = 1;
    schedule.spec.schedule.anchor_at_us = start;
    schedule.spec.schedule.misfire.policy = "catch_up".into();
    let legacy_revision = store.apply(&schedule, start).unwrap();
    let legacy_identity = store.manifest_for("local/hello").unwrap().0;
    let legacy_bytes = revision(&store, &legacy_revision);
    let v5_migrations = migration_records(&store);
    let v5_backup = backup_read_only(&source, "v5", &instance).unwrap();
    assert_eq!(v5_backup.manifest.schema_version, 5);
    drop(store);

    let old_target = scratch.path().join("v5-donor-target");
    restore(
        &old_target,
        Path::new(&v5_backup.path),
        None,
        EVIDENCE,
        false,
    )
    .unwrap();
    let old_restored = Store::open(&old_target).unwrap();
    assert!(old_restored.restore_required().unwrap());
    assert!(old_restored.paused().unwrap());
    assert_eq!(old_restored.instance_id().unwrap(), instance);
    assert_eq!(
        old_restored.manifest_for("local/hello").unwrap().0,
        legacy_identity
    );
    assert_eq!(revision(&old_restored, &legacy_revision), legacy_bytes);
    assert_eq!(&migration_records(&old_restored)[..5], v5_migrations);
    drop(old_restored);

    let mut store = Store::open(&source).unwrap();
    assert_eq!(store.instance_id().unwrap(), instance);
    assert_eq!(
        store.manifest_for("local/hello").unwrap().0,
        legacy_identity
    );
    assert_eq!(revision(&store, &legacy_revision), legacy_bytes);
    let v6_migrations = migration_records(&store);
    assert_eq!(v6_migrations.len(), SCHEMA_VERSION as usize);
    assert_eq!(&v6_migrations[..5], v5_migrations);

    let mut manual = Manifest::parse(include_str!("../examples/one-shot.yaml")).unwrap();
    manual.spec.execution.trusted_launch = Some(crate::config::TrustedLaunchOptIn {
        version: 1,
        payload_sha256: "a".repeat(64),
    });
    let pinned_revision = store.apply(&manual, now_us()).unwrap();
    let workload = store.manifest_for("local/manual-example").unwrap().0;
    let operation = queue(&mut store, &workload, "first");
    let launch = store.claim_due(now_us()).unwrap().unwrap();
    assert!(launch.manifest.spec.execution.trusted_launch.is_some());
    let at = now_us();
    let mut pending = store.start_trusted_requested(&launch, at).unwrap();
    let pid = std::process::id();
    store
        .trusted_running(&launch, &mut pending, pid, at + 1)
        .unwrap();
    let consume_time = at + 2;
    assert_eq!(
        store
            .consume_verified_child(&pending, pid, || Some(consume_time))
            .unwrap(),
        ClaimDecision::Fresh
    );
    let spent = claim_record(&store);
    assert_eq!(spent.0, launch.attempt_id);
    assert_eq!(spent.4, consume_time);
    let pinned_bytes = revision(&store, &pinned_revision);

    let backup = backup_read_only(&source, "spent", &instance).unwrap();
    let donor = Path::new(&backup.path);
    let sealed_db = fs::read(donor).unwrap();
    let sealed_manifest = fs::read(sidecar(donor)).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&sealed_db)),
        backup.manifest.database_sha256
    );
    drop(store);
    assert_eq!(
        Store::open_v5_fixture(&source).err().unwrap().code,
        "SCHEMA_UNSUPPORTED"
    );

    let cutoff = schedule.next_after(backup.manifest.backup_at_us).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while now_us() < cutoff {
        assert!(Instant::now() < deadline, "wall clock did not reach cutoff");
        thread::sleep(Duration::from_millis(5));
    }
    let target = scratch.path().join("v6-target");
    let marker = restore(&target, donor, Some(cutoff), EVIDENCE, false).unwrap();
    assert_eq!(marker.evidence, EVIDENCE);
    assert_eq!(marker.backup_at_us, backup.manifest.backup_at_us);
    assert_eq!(marker.cutoff_us, Some(cutoff));
    assert_eq!(fs::read(target.join("state.db")).unwrap(), sealed_db);
    let mut restored = Store::open(&target).unwrap();
    assert!(restored.paused().unwrap());
    assert!(restored.restore_required().unwrap());
    assert!(restored.claim_due(cutoff + SECOND).unwrap().is_none());
    assert_eq!(restored.instance_id().unwrap(), instance);
    assert_eq!(migration_records(&restored), v6_migrations);
    assert_eq!(revision(&restored, &legacy_revision), legacy_bytes);
    assert_eq!(revision(&restored, &pinned_revision), pinned_bytes);
    let [unknown] = restored.history().unwrap().try_into().unwrap();
    assert_eq!(unknown.attempt_id, launch.attempt_id);
    assert_eq!(unknown.execution_id, launch.execution_id);
    assert_eq!(unknown.state, "UNKNOWN");
    let status = restored.status(false).unwrap();
    assert_eq!((status.active, status.unknown), (1, 1));
    assert_eq!(claim_record(&restored), spent);
    let operation_state: (String, String) = restored
        .connection
        .query_row(
            "SELECT execution_id,state FROM operations WHERE id=?1",
            [&operation],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        operation_state,
        (launch.execution_id.clone(), "UNKNOWN".into())
    );

    assert!(
        restored
            .restore_resume(cutoff - 1, EVIDENCE, "local-owner")
            .is_err()
    );
    assert!(restored.paused().unwrap());
    restored
        .restore_resume(cutoff, EVIDENCE, "local-owner")
        .unwrap();
    assert!(!restored.paused().unwrap());
    let quarantine: (i64, i64, String, i64) = restored
        .connection
        .query_row(
            "SELECT backup_at_us,cutoff_us,evidence,unresolved_attempts FROM restore_quarantine",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        quarantine,
        (backup.manifest.backup_at_us, cutoff, EVIDENCE.into(), 1)
    );
    assert_eq!(
        restored
            .consume_verified_child(&pending, pid, || Some(consume_time))
            .unwrap(),
        ClaimDecision::Denied
    );
    let mut future = manual.clone();
    future
        .spec
        .execution
        .args
        .push("distinct fixture request".into());
    let future_revision = restored.apply(&future, now_us()).unwrap();
    let competing = queue(&mut restored, &workload, "distinct");
    assert!(restored.claim_due(cutoff).unwrap().is_none());
    let queued: bool = restored
        .connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM manual_queue WHERE operation_id=?1 AND revision_id=?2)",
            params![competing, future_revision],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        queued,
        "a distinct opt-in request must not take the UNKNOWN slot"
    );
    assert_eq!(restored.history().unwrap().len(), 1);
    let next = restored.claim_due(cutoff + SECOND).unwrap().unwrap();
    assert_eq!(next.due_at_us, cutoff + SECOND);
    assert!(next.manifest.spec.execution.trusted_launch.is_none());

    manual.spec.execution.trusted_launch = None;
    let fallback_revision = restored.apply(&manual, now_us()).unwrap();
    assert_ne!(fallback_revision, pinned_revision);
    drop(restored);
    let fallback = Store::open(&target).unwrap();
    assert_eq!(
        fallback.manifest_for("local/manual-example").unwrap().1,
        fallback_revision
    );
    assert_eq!(fallback.instance_id().unwrap(), instance);
    assert!(
        fallback
            .history()
            .unwrap()
            .iter()
            .any(|entry| { entry.attempt_id == launch.attempt_id && entry.state == "UNKNOWN" })
    );
    assert_eq!(claim_record(&fallback), spent);
    assert_eq!(revision(&fallback, &pinned_revision), pinned_bytes);
    assert_eq!(fs::read(donor).unwrap(), sealed_db);
    assert_eq!(fs::read(sidecar(donor)).unwrap(), sealed_manifest);
}

#[test]
fn v6_snapshot_checks_reject_bad_seals_and_catalog_before_replacement() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("source");
    let target = scratch.path().join("target");
    let store = Store::open(&source).unwrap();
    let instance = store.instance_id().unwrap();
    let original = backup_read_only(&source, "original", &instance).unwrap();
    let target_id = Store::open(&target).unwrap().instance_id().unwrap();
    let before = fs::read(target.join("state.db")).unwrap();

    let donor = scratch.path().join("bad-catalog.db");
    fs::copy(&original.path, &donor).unwrap();
    let db = Connection::open(&donor).unwrap();
    db.execute(
        "UPDATE schema_migrations SET checksum='different-catalog' WHERE version=?1",
        [SCHEMA_VERSION],
    )
    .unwrap();
    drop(db);
    let manifest_path = sidecar(&donor);
    let mut manifest = original.manifest.clone();
    write_new(&manifest_path, &serde_json::to_vec(&manifest).unwrap()).unwrap();
    let check_restore = |code| {
        assert_eq!(
            restore(&target, &donor, None, EVIDENCE, true)
                .unwrap_err()
                .code,
            code
        );
        assert_eq!(fs::read(target.join("state.db")).unwrap(), before);
        assert!(!target.join("restore-required.json").exists());
        assert!(!target.join("restore-installing").exists());
    };
    check_restore("BACKUP_INVALID");
    manifest.database_sha256 = digest(&donor).unwrap();
    fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    check_restore("SCHEMA_UNSUPPORTED");
    assert_eq!(
        Store::open(&target).unwrap().instance_id().unwrap(),
        target_id
    );

    store
        .connection
        .execute(
            "UPDATE schema_migrations SET checksum='different-catalog' WHERE version=?1",
            [SCHEMA_VERSION],
        )
        .unwrap();
    assert_eq!(
        backup_read_only(&source, "bad", &instance)
            .unwrap_err()
            .code,
        "SCHEMA_UNSUPPORTED"
    );
    assert!(!source.join("backups/bad.db").exists());
    assert!(!source.join("backups/bad.db.manifest.json").exists());
}

fn queue(store: &mut Store, workload: &str, key: &str) -> String {
    let value = execute(
        store,
        AppCommand::Run {
            id: workload.into(),
            idempotency_key: key.into(),
        },
        None,
    )
    .unwrap();
    assert_eq!(value["state"], "ACCEPTED");
    value["id"].as_str().unwrap().into()
}

fn revision(store: &Store, id: &str) -> (String, String) {
    store
        .connection
        .query_row(
            "SELECT spec_json,spec_hash FROM workload_revisions WHERE id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

fn migration_records(store: &Store) -> Vec<(u32, String, i64)> {
    store
        .connection
        .prepare("SELECT version,checksum,applied_at_us FROM schema_migrations ORDER BY version")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn claim_record(store: &Store) -> (String, String, i64, i64, i64, String) {
    let claim = store.connection.query_row(
        "SELECT c.attempt_id,c.payload_sha256,c.requested_at_us,c.expires_at_us,c.consumed_at_us,a.external_handle_json
         FROM trusted_launch_claims c JOIN attempts a ON a.id=c.attempt_id", [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
    ).unwrap();
    let count: i64 = store
        .connection
        .query_row("SELECT count(*) FROM trusted_launch_claims", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 1);
    claim
}
