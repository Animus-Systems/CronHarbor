use super::*;

#[path = "trusted_launch_ipc.rs"]
mod ipc;

const NOW: i64 = 60_000_000;
const PID: u32 = 2345;
const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn fixture() -> (tempfile::TempDir, Store, Launch) {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join("state")).unwrap();
    let mut manifest = Manifest::parse(include_str!("../../examples/hello.yaml")).unwrap();
    manifest.spec.timeout_seconds = 2;
    manifest.spec.execution.trusted_launch = Some(crate::config::TrustedLaunchOptIn {
        version: 1,
        payload_sha256: DIGEST.into(),
    });
    store.apply(&manifest, 0).unwrap();
    let launch = store.claim_due(NOW).unwrap().unwrap();
    (dir, store, launch)
}

// Negative fixtures corrupt the revision after ordinary typed admission.
fn pin(store: &Store, launch: &Launch, opt_in: serde_json::Value) {
    store.connection.execute(
        "UPDATE workload_revisions SET spec_json=json_set(spec_json,'$.spec.execution.trustedLaunch',json(?1))
         WHERE id=(SELECT revision_id FROM executions WHERE id=?2)",
        params![opt_in.to_string(), launch.execution_id],
    ).unwrap();
}

fn consume(
    store: &mut Store,
    pending: &PendingTrustedLaunch,
    identity: &TrustedLaunchIdentity,
    pid: u32,
    at: i64,
) -> Result<ClaimDecision> {
    store.consume_trusted_launch(
        &VerifiedNativeClaim {
            pending,
            identity,
            pid,
        },
        at,
    )
}

fn state(store: &Store) -> String {
    store.history().unwrap().remove(0).state
}

fn consumed_at(store: &Store) -> Option<i64> {
    store
        .connection
        .query_row(
            "SELECT consumed_at_us FROM trusted_launch_claims",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn exact_native_receipt_gives_one_fresh_commit_under_owner_contention() {
    use std::sync::{Barrier, Mutex};

    let (_dir, mut store, launch) = fixture();

    let mut pending = store.start_trusted_requested(&launch, NOW).unwrap();
    let identity = &pending.identity;
    assert_eq!(identity.execution_id, launch.execution_id);
    assert_eq!(identity.attempt_id, launch.attempt_id);
    assert_eq!(identity.instance_id, store.instance_id().unwrap());
    assert_eq!(identity.trigger, TrustedTrigger::Schedule);
    assert_eq!(identity.payload_sha256, DIGEST);
    assert_eq!(pending.expires_at_us, NOW + 2_000_000);
    assert_eq!(state(&store), "START_REQUESTED");
    assert!(store.start_trusted_requested(&launch, NOW + 1).is_err());
    assert_eq!(
        consume(&mut store, &pending, identity, PID, NOW + 1).unwrap(),
        ClaimDecision::Denied
    );
    store
        .trusted_running(&launch, &mut pending, PID, NOW + 1)
        .unwrap();
    let identity = &pending.identity;

    let store = Mutex::new(store);
    let gate = Barrier::new(2);
    let decisions = std::thread::scope(|scope| {
        let claim = || {
            gate.wait();
            consume(&mut store.lock().unwrap(), &pending, identity, PID, NOW + 2).unwrap()
        };
        let a = scope.spawn(claim);
        let b = scope.spawn(claim);
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert!(decisions.contains(&ClaimDecision::Fresh));
    assert!(decisions.contains(&ClaimDecision::Denied));
    let store = store.into_inner().unwrap();
    assert_eq!(consumed_at(&store), Some(NOW + 2));
    for observation in [
        serde_json::to_string(&store.status(false).unwrap()).unwrap(),
        serde_json::to_string(&store.history().unwrap()).unwrap(),
    ] {
        assert!(!observation.contains(DIGEST));
        assert!(!observation.contains("consumed"));
    }
}

#[test]
fn same_owner_unknown_cannot_accept_an_ordinary_native_receipt() {
    for receipted in [false, true] {
        let (_dir, mut store, launch) = fixture();

        let mut pending = store.start_trusted_requested(&launch, NOW).unwrap();
        if receipted {
            store
                .trusted_running(&launch, &mut pending, PID, NOW + 1)
                .unwrap();
        }
        store
            .finish(
                &launch,
                &crate::process::Outcome {
                    state: crate::process::EndState::Unknown,
                    error_code: Some("EXECUTOR_UNAVAILABLE"),
                    exit_code: None,
                    log_bytes: 0,
                    log_truncated: false,
                },
                NOW + 2,
            )
            .unwrap();
        assert_eq!(state(&store), "UNKNOWN");
        let legacy_receipt = serde_json::json!({"pid": PID, "launchNonce": launch.launch_nonce});
        assert_eq!(
            store
                .running_handle(&launch, &legacy_receipt.to_string(), NOW + 3)
                .unwrap_err()
                .code,
            "STATE_CONFLICT"
        );
        assert_eq!(
            store.running(&launch, PID, NOW + 3).unwrap_err().code,
            "STATE_CONFLICT"
        );
        assert_eq!(
            store
                .trusted_running(&launch, &mut pending, PID, NOW + 3)
                .unwrap_err()
                .code,
            "STATE_CONFLICT"
        );
        assert_eq!(state(&store), "UNKNOWN");
        assert_eq!(
            consume(&mut store, &pending, &pending.identity, PID, NOW + 4).unwrap(),
            ClaimDecision::Denied
        );
        assert_eq!(consumed_at(&store), None);
    }
}

#[test]
fn ordinary_native_receipt_cannot_arm_a_trusted_claim() {
    let (_dir, mut store, launch) = fixture();

    let pending = store.start_trusted_requested(&launch, NOW).unwrap();
    store.running(&launch, PID, NOW + 1).unwrap();
    assert_eq!(state(&store), "RUNNING");
    assert_eq!(
        consume(&mut store, &pending, &pending.identity, PID, NOW + 2).unwrap(),
        ClaimDecision::Denied
    );
    assert_eq!(consumed_at(&store), None);
}

#[test]
fn identity_pid_deadline_and_receipt_are_exact() {
    let (_dir, mut store, launch) = fixture();

    let mut pending = store.start_trusted_requested(&launch, NOW).unwrap();
    store
        .trusted_running(&launch, &mut pending, PID, NOW + 2)
        .unwrap();
    let identity = &pending.identity;
    let mut mismatches = Vec::new();
    for alter in [
        (|i: &mut TrustedLaunchIdentity| i.instance_id = id()) as fn(&mut TrustedLaunchIdentity),
        |i| i.workload_id = id(),
        |i| i.revision_id = id(),
        |i| i.execution_id = id(),
        |i| i.attempt_id = id(),
        |i| i.payload_sha256 = "f".repeat(64),
        |i| i.trigger = TrustedTrigger::Manual,
    ] {
        let mut wrong = identity.clone();
        alter(&mut wrong);
        mismatches.push(wrong);
    }
    for wrong in mismatches {
        assert_eq!(
            consume(&mut store, &pending, &wrong, PID, NOW + 2).unwrap(),
            ClaimDecision::Denied
        );
    }
    for (pid, at) in [
        (0, NOW + 2),
        (PID + 1, NOW + 2),
        (PID, NOW - 1),
        (PID, NOW + 1),
        (PID, pending.expires_at_us),
    ] {
        assert_eq!(
            consume(&mut store, &pending, identity, pid, at).unwrap(),
            ClaimDecision::Denied
        );
    }
    assert_eq!(consumed_at(&store), None);
    assert_eq!(
        consume(
            &mut store,
            &pending,
            identity,
            PID,
            pending.expires_at_us - 1
        )
        .unwrap(),
        ClaimDecision::Fresh
    );
}

#[test]
fn exact_in_memory_claim_is_denied_when_durable_evidence_differs() {
    for (fault, sql) in [
        (
            "instance",
            "UPDATE runtime_settings SET value='other instance' WHERE key='instance_id'",
        ),
        (
            "digest",
            "UPDATE trusted_launch_claims SET payload_sha256=lower(hex(zeroblob(32)))",
        ),
        (
            "request",
            "UPDATE trusted_launch_claims SET requested_at_us=requested_at_us+1",
        ),
        (
            "deadline equality",
            "UPDATE trusted_launch_claims SET expires_at_us=requested_at_us+2",
        ),
        (
            "deadline extension",
            "UPDATE trusted_launch_claims SET expires_at_us=expires_at_us+1",
        ),
        (
            "pid",
            "UPDATE attempts SET external_handle_json=json_set(external_handle_json,'$.pid',2346)",
        ),
        (
            "no receipt",
            "UPDATE attempts SET external_handle_json=NULL",
        ),
        (
            "invalid pinned manifest",
            "UPDATE workload_revisions SET spec_json=json_set(spec_json,'$.spec.execution.command','relative')",
        ),
    ] {
        let (_dir, mut store, launch) = fixture();

        let mut pending = store.start_trusted_requested(&launch, NOW).unwrap();
        store
            .trusted_running(&launch, &mut pending, PID, NOW + 1)
            .unwrap();
        assert_eq!(store.connection.execute(sql, []).unwrap(), 1);
        assert_eq!(
            consume(&mut store, &pending, &pending.identity, PID, NOW + 2).unwrap(),
            ClaimDecision::Denied,
            "{fault}"
        );
        assert_eq!(consumed_at(&store), None);
    }
}

#[test]
fn restore_cancel_and_revision_supersession_block_unconsumed_attempts() {
    for fault in ["restore", "cancel", "revision"] {
        let (_dir, mut store, launch) = fixture();

        let mut pending = store.start_trusted_requested(&launch, NOW).unwrap();
        store
            .trusted_running(&launch, &mut pending, PID, NOW + 1)
            .unwrap();
        match fault {
            "restore" => store.set_setting("restore_required", "true").unwrap(),
            "cancel" => {
                store
                    .connection
                    .execute(
                        "UPDATE attempts SET cancel_requested=1 WHERE id=?1",
                        [&launch.attempt_id],
                    )
                    .unwrap();
            }
            "revision" => {
                let mut next = launch.manifest.clone();
                next.spec.execution.args.push("new revision".into());
                store.apply(&next, NOW + 1).unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(
            consume(&mut store, &pending, &pending.identity, PID, NOW + 2).unwrap(),
            ClaimDecision::Denied,
            "{fault}"
        );
        assert_eq!(consumed_at(&store), None);
    }
}

#[test]
fn untrusted_or_invalid_pinned_configuration_cannot_request_trusted_start() {
    for opt in [
        None,
        Some(serde_json::Value::Null),
        Some(serde_json::json!({"version":2,"payloadSha256":DIGEST})),
        Some(serde_json::json!({"version":1,"payloadSha256":"xyz"})),
        Some(serde_json::json!({"version":1,"payloadSha256":DIGEST,"extra":false})),
    ] {
        let (_dir, mut store, launch) = fixture();
        if let Some(opt) = opt {
            pin(&store, &launch, opt);
        } else {
            store.connection.execute("UPDATE workload_revisions SET spec_json=json_remove(spec_json, '$.spec.execution.trustedLaunch')", []).unwrap();
        }
        assert!(store.start_trusted_requested(&launch, NOW).is_err());
        assert_eq!(state(&store), "LAUNCH_INTENT_RECORDED");
    }
    let (_dir, mut store, mut launch) = fixture();

    launch.execution_id = id();
    assert!(store.start_trusted_requested(&launch, NOW).is_err());
    assert_eq!(state(&store), "LAUNCH_INTENT_RECORDED");
}

#[test]
fn trusted_start_rejects_a_pinned_manifest_that_disagrees_with_the_launch_profile() {
    for (field, value) in [
        ("$.kind", serde_json::json!("OneShotJob")),
        (
            "$.spec.service.readiness",
            serde_json::json!({"command":"/bin/true", "intervalSeconds":1, "timeoutSeconds":1}),
        ),
        ("$.spec.execution.unexpected", serde_json::json!(true)),
    ] {
        let (_dir, mut store, launch) = fixture();

        store
            .connection
            .execute(
                "UPDATE workload_revisions SET spec_json=json_set(spec_json,?1,json(?2))",
                params![field, value.to_string()],
            )
            .unwrap();
        assert!(
            store
                .start_trusted_requested(&launch, NOW)
                .is_err_and(|e| e.code == "STATE_CONFLICT"),
            "did not reject {field} with STATE_CONFLICT"
        );
        assert_eq!(state(&store), "LAUNCH_INTENT_RECORDED");
        assert_eq!(
            store
                .connection
                .query_row("SELECT count(*) FROM trusted_launch_claims", [], |row| row
                    .get::<_, i64>(
                    0
                ))
                .unwrap(),
            0
        );
    }
}

#[test]
fn sqlite_write_and_commit_failures_do_not_return_freshness_or_partial_start() {
    let (_dir, mut store, launch) = fixture();

    store.connection.execute_batch("CREATE TEMP TRIGGER fail_start BEFORE INSERT ON trusted_launch_claims BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
    assert_eq!(
        store
            .start_trusted_requested(&launch, NOW)
            .err()
            .unwrap()
            .code,
        "PERSISTENCE_UNAVAILABLE"
    );
    assert_eq!(state(&store), "LAUNCH_INTENT_RECORDED");
    store
        .connection
        .execute_batch("DROP TRIGGER fail_start")
        .unwrap();
    let mut pending = store.start_trusted_requested(&launch, NOW).unwrap();
    store
        .trusted_running(&launch, &mut pending, PID, NOW + 1)
        .unwrap();
    store.connection.execute_batch(
        "CREATE TEMP TABLE no_parent(id INTEGER PRIMARY KEY);
         CREATE TEMP TABLE fail_fk(id INTEGER REFERENCES no_parent(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TEMP TRIGGER fail_commit AFTER UPDATE ON trusted_launch_claims BEGIN INSERT INTO fail_fk VALUES(1); END;"
    ).unwrap();
    assert_eq!(
        consume(&mut store, &pending, &pending.identity, PID, NOW + 2)
            .unwrap_err()
            .code,
        "PERSISTENCE_UNAVAILABLE"
    );
    assert_eq!(consumed_at(&store), None);
}

#[test]
fn restart_keeps_unreceipted_pending_and_spent_attempts_unknown() {
    for (receipted, consumed) in [(false, false), (true, false), (true, true)] {
        let (dir, mut store, launch) = fixture();

        let mut pending = store.start_trusted_requested(&launch, NOW).unwrap();
        if receipted {
            store
                .trusted_running(&launch, &mut pending, PID, NOW + 1)
                .unwrap();
        }
        if consumed {
            assert_eq!(
                consume(&mut store, &pending, &pending.identity, PID, NOW + 2).unwrap(),
                ClaimDecision::Fresh
            );
        }
        drop(store);
        let mut store = Store::open(&dir.path().join("state")).unwrap();
        assert_eq!(state(&store), "UNKNOWN");
        assert_eq!(store.status(false).unwrap().unknown, 1);
        assert_eq!(consumed_at(&store), consumed.then_some(NOW + 2));
        assert_eq!(
            consume(&mut store, &pending, &pending.identity, PID, NOW + 3).unwrap(),
            ClaimDecision::Denied
        );
        // Legacy scheduler cannot yet parse the staged opt-in document. Restore
        // only the fixture manifest, then exercise the real overlap gate.
        store.connection.execute("UPDATE workload_revisions SET spec_json=json_remove(spec_json,'$.spec.execution.trustedLaunch')", []).unwrap();
        assert!(store.claim_due(NOW + 60_000_000).unwrap().is_none());
        assert_eq!(store.history().unwrap().len(), 1);
    }
}

#[test]
fn v5_upgrade_preserves_existing_evidence_and_checks_schema_constraints() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let mut v5 = Store::open_v5_fixture(&state_dir).unwrap();
    let version = |store: &Store| {
        store
            .connection
            .query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
            .unwrap()
    };
    assert_eq!(
        version(&v5),
        5,
        "the donor must use the released v5 catalog"
    );
    let manifest = Manifest::parse(include_str!("../../examples/hello.yaml")).unwrap();
    v5.apply(&manifest, 0).unwrap();
    let launch = v5.claim_due(NOW).unwrap().unwrap();
    v5.start_requested(&launch.attempt_id, NOW).unwrap();
    let instance = v5.instance_id().unwrap();
    drop(v5);
    let store = Store::open(&state_dir).unwrap();
    assert_eq!(version(&store), 6);
    assert_eq!(store.instance_id().unwrap(), instance);
    assert_eq!(state(&store), "UNKNOWN");
    assert_eq!(store.history().unwrap()[0].attempt_id, launch.attempt_id);
    let backup = std::fs::read_dir(&state_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("pre-migration-6-")
        })
        .unwrap();
    assert_eq!(
        std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let backup =
        Connection::open_with_flags(backup, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        backup
            .query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
            .unwrap(),
        5
    );
    assert_eq!(
        store
            .connection
            .query_row("SELECT count(*) FROM trusted_launch_claims", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );

    let insert = "INSERT INTO trusted_launch_claims(attempt_id,payload_sha256,requested_at_us,expires_at_us,consumed_at_us) VALUES(?1,?2,?3,?4,?5)";
    for (attempt, digest, requested, expiry, consumed) in [
        (None, Some(DIGEST), Some(NOW), Some(NOW + 5), None),
        (
            Some("missing"),
            Some(DIGEST),
            Some(NOW),
            Some(NOW + 5),
            None,
        ),
        (
            Some(launch.attempt_id.as_str()),
            None,
            Some(NOW),
            Some(NOW + 5),
            None,
        ),
        (
            Some(&launch.attempt_id),
            Some("xyz"),
            Some(NOW),
            Some(NOW + 5),
            None,
        ),
        (
            Some(&launch.attempt_id),
            Some(DIGEST),
            None,
            Some(NOW + 5),
            None,
        ),
        (
            Some(&launch.attempt_id),
            Some(DIGEST),
            Some(NOW),
            None,
            None,
        ),
        (
            Some(&launch.attempt_id),
            Some(DIGEST),
            Some(-1),
            Some(NOW + 5),
            None,
        ),
        (
            Some(&launch.attempt_id),
            Some(DIGEST),
            Some(NOW),
            Some(NOW),
            None,
        ),
        (
            Some(&launch.attempt_id),
            Some(DIGEST),
            Some(NOW),
            Some(NOW + 5_000_001),
            None,
        ),
        (
            Some(&launch.attempt_id),
            Some(DIGEST),
            Some(NOW),
            Some(NOW + 5),
            Some(NOW - 1),
        ),
        (
            Some(&launch.attempt_id),
            Some(DIGEST),
            Some(NOW),
            Some(NOW + 5),
            Some(NOW + 5),
        ),
    ] {
        assert!(
            store
                .connection
                .execute(
                    insert,
                    params![attempt, digest, requested, expiry, consumed]
                )
                .is_err()
        );
    }
    for digest in [
        DIGEST.to_uppercase(),
        format!("{DIGEST}\0"),
        format!("{}g", &DIGEST[..63]),
    ] {
        assert!(
            store
                .connection
                .execute(
                    insert,
                    params![launch.attempt_id, digest, NOW, NOW + 5, Option::<i64>::None]
                )
                .is_err()
        );
    }
    for result in [
        store.connection.execute(
            insert,
            params![
                launch.attempt_id,
                DIGEST.as_bytes(),
                NOW,
                NOW + 5,
                Option::<i64>::None
            ],
        ),
        store.connection.execute(
            insert,
            params![
                launch.attempt_id,
                DIGEST,
                NOW.to_string(),
                NOW + 5,
                Option::<i64>::None
            ],
        ),
        store.connection.execute(
            insert,
            params![
                launch.attempt_id,
                DIGEST,
                NOW,
                60_000_005.0,
                Option::<i64>::None
            ],
        ),
        store.connection.execute(
            insert,
            params![launch.attempt_id, DIGEST, NOW, NOW + 5, NOW.to_string()],
        ),
    ] {
        assert!(result.is_err());
    }
    assert_eq!(
        store
            .connection
            .execute(
                insert,
                params![launch.attempt_id, DIGEST, NOW, NOW + 5, Option::<i64>::None]
            )
            .unwrap(),
        1
    );
    assert!(
        store
            .connection
            .execute(
                insert,
                params![launch.attempt_id, DIGEST, NOW, NOW + 5, Option::<i64>::None]
            )
            .is_err()
    );
    drop(store);
    assert!(Store::open_v5_fixture(&state_dir).is_err_and(|e| e.code == "SCHEMA_UNSUPPORTED"));
    if let Some(binary) = std::env::var_os("HARBOR_V5_TEST_BINARY") {
        let refusal = std::process::Command::new(binary)
            .arg("--state-dir")
            .arg(state_dir)
            .args(["server", "--paused"])
            .output()
            .unwrap();
        assert!(!refusal.status.success());
        assert!(String::from_utf8_lossy(&refusal.stderr).contains("SCHEMA_UNSUPPORTED"));
    }
}

#[test]
fn native_consume_resamples_expiry_before_update() {
    let (_dir, mut store, launch) = fixture();

    let mut pending = store.start_trusted_requested(&launch, NOW).unwrap();
    store
        .trusted_running(&launch, &mut pending, PID, NOW + 1)
        .unwrap();
    let first = std::cell::Cell::new(true);
    let clock = || Some(pending.expires_at_us - i64::from(first.replace(false)));
    assert_eq!(
        store.consume_verified_child(&pending, PID, clock).unwrap(),
        ClaimDecision::Denied
    );
    assert_eq!(consumed_at(&store), None);
}

#[test]
fn native_consume_rolls_back_if_expiry_arrives_before_commit() {
    let (_dir, mut store, launch) = fixture();

    let mut pending = store.start_trusted_requested(&launch, NOW).unwrap();
    store
        .trusted_running(&launch, &mut pending, PID, NOW + 1)
        .unwrap();
    let samples = std::cell::Cell::new(0);
    let clock = || {
        let count = samples.get() + 1;
        samples.set(count);
        Some(pending.expires_at_us - i64::from(count < 3))
    };
    assert_eq!(
        store.consume_verified_child(&pending, PID, clock).unwrap(),
        ClaimDecision::Denied
    );
    assert_eq!(samples.get(), 3);
    assert!(store.connection.is_autocommit());
    assert_eq!(consumed_at(&store), None);
}

#[test]
fn native_consume_refuses_a_held_write_lock_and_restores_the_timeout() {
    let (_dir, mut store, launch) = fixture();

    let mut pending = store.start_trusted_requested(&launch, NOW).unwrap();
    store
        .trusted_running(&launch, &mut pending, PID, NOW + 1)
        .unwrap();
    store
        .connection
        .busy_timeout(Duration::from_millis(50))
        .unwrap();
    let writer = Connection::open(store.directory.join("state.db")).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let decision = store.consume_verified_child(&pending, PID, || Some(NOW + 2));
    let timeout: i64 = store
        .connection
        .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
        .unwrap();
    assert_eq!(timeout, 50);
    assert_eq!(decision.unwrap(), ClaimDecision::Denied);
    assert_eq!(consumed_at(&store), None);
}
