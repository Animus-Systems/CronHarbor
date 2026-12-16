use super::*;
use crate::trusted_launch_transport::fixture::{OwnedChild, installed_fixture, mark_completed};
use rusqlite::{Connection, OpenFlags};

#[path = "trusted_launch_recovery_tests.rs"]
pub(super) mod abrupt_recovery;

const PARENT: &str = "server::trusted_launch_tests::daemon_entrypoint";
const CHILD: &str = "server::trusted_launch_tests::native_child_entrypoint";
const OWNER: &str = "server::trusted_launch_tests::owner_entrypoint";
const PAYLOAD: &[u8] = b"disposable real scheduler request";

#[test]
fn opt_in_fences_only_older_legacy_queued_revisions() {
    for enable_trust in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = Store::open(&tmp.path().join("state")).unwrap();
        let mut legacy = Manifest::parse(include_str!("../../examples/one-shot.yaml")).unwrap();
        legacy.spec.execution.command = "/bin/true".into();
        legacy.spec.retry.policy = "idempotent".into();
        legacy.spec.retry.max_attempts = 2;
        let original = store.apply(&legacy, crate::now_us()).unwrap();
        let run = crate::application::execute(
            &mut store,
            crate::contracts::AppCommand::Run {
                id: "local/manual-example".into(),
                idempotency_key: "fixture-old-queue".into(),
            },
            None,
        )
        .unwrap();
        assert_eq!(run["state"], "ACCEPTED");
        let mut current = legacy.clone();
        current.spec.execution.args.push("new revision".into());
        if enable_trust {
            current.spec.retry = Default::default();
            current.spec.execution.trusted_launch = Some(crate::config::TrustedLaunchOptIn {
                version: 1,
                payload_sha256: digest(),
            });
        }
        assert_ne!(store.apply(&current, crate::now_us()).unwrap(), original);
        let launch = store.claim_due(crate::now_us()).unwrap().unwrap();
        assert!(launch.manifest.spec.execution.trusted_launch.is_none());
        let (attempt_id, execution_id) = (launch.attempt_id.clone(), launch.execution_id.clone());
        let mut native = Vec::new();
        dispatch(
            &mut store,
            launch,
            &mut native,
            &mut Vec::new(),
            &mut BTreeMap::new(),
        )
        .unwrap();
        if enable_trust {
            assert!(native.is_empty(), "the superseded launch spawned a child");
            let [result]: [_; 1] = store.history().unwrap().try_into().unwrap();
            assert_eq!(result.attempt_id, attempt_id);
            assert_eq!(result.execution_id, execution_id);
            assert_eq!(result.state, "CANCELLED");
            assert_eq!(result.error_code.as_deref(), Some("REVISION_SUPERSEDED"));
            assert!(
                store
                    .claim_due(crate::now_us() + 10_000_000)
                    .unwrap()
                    .is_none()
            );
        } else {
            assert_eq!(native.len(), 1, "all-legacy queues keep pinned semantics");
        }
    }
}

fn digest() -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(PAYLOAD))
}

fn run_case(mode: &str) {
    let install = installed_fixture();
    let status = OwnedChild::launch(&install.path().join("fixture"), PARENT, mode, Path::new(""))
        .status(Duration::from_secs(20));
    assert!(status.success(), "real daemon case {mode} failed: {status}");
}

#[test]
fn trusted_real_daemon_grants_only_after_commit() {
    run_case("ack");
}

#[test]
fn trusted_missing_owner_confirmation_withholds_ack_after_spend() {
    run_case("owner-missing");
}

#[test]
fn trusted_daemon_waits_for_separate_owner_on_same_committed_attempt() {
    run_case("owner-confirmed");
    run_case("owner-disconnected");
}

#[test]
fn owner_required_revision_refuses_before_spawn_without_installation_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let mut store = Store::open(&tmp.path().join("state")).unwrap();
    let mut document: serde_json::Value = serde_json::to_value(
        Manifest::parse(
            &include_str!("../../examples/hello.yaml")
                .replace("name: hello", "name: manual-example"),
        )
        .unwrap(),
    )
    .unwrap();
    document["spec"]["execution"]["command"] = json!("/bin/true");
    document["spec"]["execution"]["trustedLaunch"] = json!({"version":2,"payloadSha256":digest()});
    let manifest = Manifest::parse(&document.to_string()).unwrap();
    store.apply(&manifest, crate::now_us()).unwrap();
    crate::application::execute(
        &mut store,
        crate::contracts::AppCommand::Run {
            id: "local/manual-example".into(),
            idempotency_key: "owner-no-config".into(),
        },
        None,
    )
    .unwrap();
    let launch = store.claim_due(crate::now_us()).unwrap().unwrap();
    assert!(
        trusted_launch::dispatch(
            &mut store,
            &launch,
            &AtomicBool::new(false),
            None,
            None,
            None
        )
        .unwrap()
        .is_none()
    );
    let count: i64 = store
        .connection
        .query_row("SELECT count(*) FROM trusted_launch_claims", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
    assert_eq!(store.history().unwrap().len(), 1);
}

#[test]
fn trusted_clean_exit_without_grant_is_not_success() {
    run_case("no-grant");
}

#[test]
fn trusted_lost_ack_retains_unknown_after_clean_child_exit() {
    run_case("lost-ack");
}

#[test]
fn accepted_cancel_stops_the_real_daemon_before_consume() {
    run_case("cancel");
}

#[test]
fn public_scheduled_file_job_grants_only_after_commit() {
    run_case("scheduled");
}

#[test]
fn public_owner_required_schedule_loads_pins_and_grants_after_live_confirmation() {
    run_case("scheduled-owner");
}

#[test]
fn trusted_v1_scheduled_job_survives_invalid_owner_settings() {
    run_case("scheduled-invalid-owner");
}

#[test]
fn public_restored_schedule_runs_the_attested_receiver_after_cutoff() {
    run_case("scheduled-restored");
}

#[test]
#[ignore = "disposable daemon subprocess entrypoint"]
fn daemon_entrypoint() {
    let exe = std::env::current_exe().unwrap();
    let install = exe.parent().unwrap();
    let mode = std::env::var(crate::trusted_launch_transport::fixture::MODE).unwrap();
    let directory = install.join("state");
    if matches!(
        mode.as_str(),
        "scheduled" | "scheduled-restored" | "scheduled-owner" | "scheduled-invalid-owner"
    ) {
        run_public_schedule(install, &directory, &exe, &mode);
        mark_completed();
        return;
    }
    let mut store = Store::open(&directory).unwrap();
    if mode == "replacement" {
        run_with_store(store, &[], false, None, Arc::default(), None, None).unwrap();
        mark_completed();
        return;
    }
    let mut manifest = if mode.starts_with("owner-") {
        Manifest::parse(
            &include_str!("../../examples/hello.yaml")
                .replace("name: hello", "name: manual-example"),
        )
        .unwrap()
    } else {
        Manifest::parse(include_str!("../../examples/one-shot.yaml")).unwrap()
    };
    manifest.spec.execution.command = exe.to_str().unwrap().into();
    manifest.spec.execution.args = ["--ignored", "--exact", CHILD].map(str::to_owned).into();
    fs::write(install.join("mode"), &mode).unwrap();
    manifest.spec.execution.trusted_launch = Some(crate::config::TrustedLaunchOptIn {
        version: if mode.starts_with("owner-") { 2 } else { 1 },
        payload_sha256: digest(),
    });
    store.apply(&manifest, crate::now_us()).unwrap();
    let (workload, _, _) = store.manifest_for("local/manual-example").unwrap();
    let result = crate::application::execute(
        &mut store,
        crate::contracts::AppCommand::Run {
            id: workload.clone(),
            idempotency_key: "native-join".into(),
        },
        None,
    )
    .unwrap();
    assert_eq!(result["state"], "ACCEPTED");
    let op_id = result["id"].as_str().unwrap();
    let crashing = mode == "crash-before-spawn";
    let competing = (mode == "lost-ack" || crashing).then(|| {
        let result = crate::application::execute(
            &mut store,
            crate::contracts::AppCommand::Run {
                id: workload,
                idempotency_key: "native-competing".into(),
            },
            None,
        )
        .unwrap();
        assert_eq!(result["state"], "ACCEPTED");
        let first: String = store
            .connection
            .query_row(
                "SELECT operation_id FROM manual_queue ORDER BY created_at_us,operation_id LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(first, op_id);
        result["id"].as_str().unwrap().to_owned()
    });
    let proof_workload = competing.as_ref().map(|_| {
        let mut proof = manifest.clone();
        proof.metadata.name = "native-poll-proof".into();
        proof.spec.execution.command = "/bin/true".into();
        proof.spec.execution.args.clear();
        proof.spec.execution.trusted_launch = None;
        store.apply(&proof, crate::now_us()).unwrap();
        store.manifest_for("local/native-poll-proof").unwrap().0
    });
    if crashing {
        let pause_at_cut = |route: &Path| {
            fs::write(
                install.join("before-spawn"),
                route.as_os_str().as_encoded_bytes(),
            )
            .unwrap();
            let deadline = Instant::now() + Duration::from_secs(8);
            while let Some(left) = deadline.checked_duration_since(Instant::now()) {
                thread::park_timeout(left);
            }
            panic!("crash fixture was not killed at the pre-spawn cut");
        };
        run_with_store(
            store,
            &[],
            false,
            None,
            Arc::default(),
            Some(&pause_at_cut),
            None,
        )
        .unwrap();
        panic!("crash fixture returned without owner loss");
    }
    let evidence =
        Connection::open_with_flags(directory.join("state.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let stopping = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stopping);
    let row = || {
        evidence.query_row(
        "SELECT a.state, json_extract(a.external_handle_json,'$.pid'), a.exit_code, c.consumed_at_us,
                a.execution_id,a.cancel_requested
         FROM operations op JOIN attempts a ON a.execution_id=op.execution_id
         LEFT JOIN trusted_launch_claims c ON c.attempt_id=a.id WHERE op.id=?1",
        [op_id],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<u32>>(1)?, r.get::<_, Option<i32>>(2)?, r.get::<_, Option<i64>>(3)?, r.get::<_, String>(4)?, r.get::<_, bool>(5)?)),
    )
    };
    let route = install.join("owner.sock");
    let owner = matches!(mode.as_str(), "owner-confirmed" | "owner-disconnected")
        .then(|| OwnedChild::launch(&exe, OWNER, &mode, &route));
    let required = if let Some(owner) = &owner {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !install.join("owner-ready").is_file() {
            assert!(Instant::now() < deadline, "owner listener did not start");
            thread::sleep(Duration::from_millis(5));
        }
        Some(trusted_launch::FixtureOwner::Socket {
            route,
            exe: exe.clone(),
            pid: i32::try_from(owner.0.id()).unwrap(),
        })
    } else {
        (mode == "owner-missing").then_some(trusted_launch::FixtureOwner::Missing)
    };
    thread::scope(|scope| {
        let worker = scope
            .spawn(move || run_with_store(store, &[], false, None, worker_stop, None, required));
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut cancel = None;
        let mut unspent_when_cancelled = false;
        let mut proof_op = None;
        let mut proof_released = false;
        let observed = loop {
            if let Some(id) = &proof_workload
                && !proof_released
                && install.join("ack-lost-after-consume").is_file()
            {
                if proof_op.is_none() {
                    let result = client(
                        &directory,
                        Request::Execute {
                            command: Box::new(crate::contracts::AppCommand::Run {
                                id: id.clone(),
                                idempotency_key: "native-poll-proof".into(),
                            }),
                            token: None,
                        },
                    );
                    match result {
                        Ok(value) if value["state"] == "ACCEPTED" => {
                            proof_op = value["id"].as_str().map(str::to_owned)
                        }
                        _ => break None,
                    }
                } else if let Some(op) = &proof_op {
                    let proof =
                        evidence.query_row("SELECT state FROM operations WHERE id=?1", [op], |r| {
                            r.get::<_, String>(0)
                        });
                    if proof.is_ok_and(|state| state == "SUCCEEDED") {
                        if fs::write(install.join("release-trusted-child"), []).is_err() {
                            break None;
                        }
                        proof_released = true;
                    }
                }
            }
            if mode == "cancel"
                && cancel.is_none()
                && install.join("offer-observed").is_file()
                && let Ok((state, _, _, consumed, execution_id, _)) = row()
            {
                unspent_when_cancelled = state == "RUNNING" && consumed.is_none();
                let result = client(
                    &directory,
                    Request::Execute {
                        command: Box::new(crate::contracts::AppCommand::Cancel {
                            execution_id,
                            idempotency_key: "native-cancel".into(),
                        }),
                        token: None,
                    },
                );
                let failed = result.is_err();
                cancel = Some(result);
                if failed {
                    break None;
                }
            }
            match row() {
                Ok(row)
                    if matches!(
                        row.0.as_str(),
                        "FAILED" | "SUCCEEDED" | "UNKNOWN" | "CANCELLED"
                    ) =>
                {
                    break Some(row);
                }
                _ if worker.is_finished() || Instant::now() >= deadline => break None,
                _ => thread::sleep(Duration::from_millis(5)),
            }
        };
        stopping.store(true, Ordering::Relaxed);
        let server_result = worker.join().unwrap();
        assert!(
            server_result.is_ok(),
            "daemon did not dispatch the pinned revision: {server_result:?}"
        );
        if mode == "cancel" {
            let response = cancel
                .expect("daemon never handled Cancel")
                .expect("Cancel command was not accepted");
            assert_eq!(response["state"], "ACCEPTED");
            assert!(unspent_when_cancelled);
            let (state, pid, _, consumed, _, requested) = observed.unwrap();
            assert_eq!(state, "CANCELLED");
            assert_eq!(consumed, None);
            assert!(requested);
            assert_eq!(
                fs::read_to_string(install.join("offer-observed")).unwrap(),
                pid.unwrap().to_string()
            );
            return;
        }
        let (state, pid, exit, consumed, _, _) =
            observed.expect("daemon did not settle the native child");
        assert_eq!(exit, Some(0));
        if matches!(mode.as_str(), "ack" | "owner-confirmed") {
            assert_eq!(state, "SUCCEEDED");
            assert!(consumed.is_some());
            assert_eq!(
                fs::read_to_string(install.join("ack-after-consume")).unwrap(),
                pid.unwrap().to_string()
            );
        } else if matches!(mode.as_str(), "owner-missing" | "owner-disconnected") {
            assert_eq!(state, "UNKNOWN");
            assert!(consumed.is_some());
            assert!(install.join("owner-no-ack").is_file());
            assert!(!install.join("ack-after-consume").exists());
        } else if let Some(competing) = competing {
            assert!(
                proof_released,
                "legacy proof did not settle while trusted child was alive"
            );
            assert_eq!(state, "UNKNOWN");
            assert!(consumed.is_some());
            let error_code: String = evidence
                .query_row(
                    "SELECT error_code FROM operations WHERE id=?1",
                    [op_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(error_code, "TRUSTED_ACK_WRITE_UNCONFIRMED");
            assert_eq!(
                fs::read_to_string(install.join("ack-lost-after-consume")).unwrap(),
                pid.unwrap().to_string()
            );
            let mut reopened = Store::open(&directory).unwrap();
            let status = reopened.status(false).unwrap();
            assert_eq!((status.active, status.unknown), (1, 1));
            assert!(reopened.claim_due(crate::now_us()).unwrap().is_none());
            let competing = crate::application::execute(
                &mut reopened,
                crate::contracts::AppCommand::Operation { id: competing },
                None,
            )
            .unwrap();
            assert_eq!(competing["state"], "ACCEPTED");
            assert_eq!(reopened.history().unwrap().len(), 2);
            let after = row().unwrap();
            assert_eq!(
                (after.0, after.1, after.2, after.3),
                (state, pid, exit, consumed)
            );
        } else {
            assert_eq!(state, "FAILED");
            assert_eq!(consumed, None);
            assert_eq!(
                fs::read_to_string(install.join("clean-child")).unwrap(),
                pid.unwrap().to_string()
            );
        }
    });
    if let Some(owner) = owner {
        assert!(owner.status(Duration::from_secs(5)).success());
        assert!(install.join("owner-saw-consume").is_file());
    }
    mark_completed();
}

fn run_public_schedule(install: &Path, directory: &Path, exe: &Path, mode: &str) {
    let anchor = crate::now_us() - 28_000_000;
    let source = include_str!("../../examples/hello.yaml")
        .replace("name: hello", "name: manual-example")
        .replace(
            "type: cron",
            &format!("type: interval\n    intervalSeconds: 30\n    anchorAtUs: {anchor}"),
        )
        .replace("command: /bin/echo", &format!("command: {}", json!(exe)))
        .replace(
            "[\"Hello from CronHarbor\"]",
            &json!(["--ignored", "--exact", CHILD]).to_string(),
        )
        .replace(
            "adapter: process",
            &format!(
                "adapter: process\n    trustedLaunch: {{version: {}, payloadSha256: '{}'}}",
                if mode == "scheduled-owner" { 2 } else { 1 },
                digest()
            ),
        );
    let path = install.join("job.yaml");
    fs::write(&path, source).unwrap();
    fs::write(install.join("mode"), mode).unwrap();
    let manifest = Manifest::read(&path).unwrap();
    if mode == "scheduled-invalid-owner" {
        let store = Store::open(directory).unwrap();
        fs::write(directory.join("trusted-owner.json"), b"not an owner config").unwrap();
        drop(store);
    }
    let owner = if mode == "scheduled-owner" {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let mut store = Store::open(directory).unwrap();
        store.apply(&manifest, crate::now_us()).unwrap();
        let (workload, revision, _) = store.manifest_for("local/manual-example").unwrap();
        let route = directory.join("trusted-owner.sock");
        let process = OwnedChild::launch(exe, OWNER, mode, &route);
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(directory.join("trusted-owner.json"))
            .unwrap();
        file.write_all(&serde_json::to_vec(&json!({"instanceId": store.instance_id().unwrap(), "workloadId": workload, "revisionId": revision, "payloadSha256": digest(), "ownerPid": process.0.id(), "ownerExecutable": exe})).unwrap()).unwrap();
        drop(store);
        let deadline = Instant::now() + Duration::from_secs(3);
        while !install.join("owner-ready").is_file() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        Some(process)
    } else {
        None
    };
    let manifests = if mode == "scheduled-restored" {
        let source = install.join("source");
        let mut donor = Store::open(&source).unwrap();
        donor.apply(&manifest, crate::now_us()).unwrap();
        let backup =
            crate::ops::backup_read_only(&source, "trusted", &donor.instance_id().unwrap())
                .unwrap();
        drop(donor);
        let cutoff = crate::now_us();
        let evidence = "disposable source owner released; cutoff verified";
        crate::ops::restore(
            directory,
            Path::new(&backup.path),
            Some(cutoff),
            evidence,
            false,
        )
        .unwrap();
        let mut restored = Store::open(directory).unwrap();
        assert!(restored.paused().unwrap());
        assert!(restored.claim_due(cutoff).unwrap().is_none());
        restored
            .restore_resume(cutoff, evidence, "local-owner")
            .unwrap();
        Vec::new()
    } else {
        vec![manifest]
    };
    let stop = Arc::new(AtomicBool::new(false));
    thread::scope(|scope| {
        let worker =
            scope.spawn(|| run_with_settings(directory, &manifests, false, None, stop.clone()));
        let deadline = Instant::now() + Duration::from_secs(8);
        while !worker.is_finished() && Instant::now() < deadline {
            if install.join("ack-after-consume").is_file()
                && Connection::open_with_flags(directory.join("state.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .and_then(|db| db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM executions WHERE trigger_kind='SCHEDULE' AND state='SUCCEEDED')",
                        [], |r| r.get::<_, bool>(0),
                    ))
                    .unwrap_or(false)
            {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap().unwrap();
    });
    let marker = fs::read_to_string(install.join("ack-after-consume")).unwrap();
    let store = Store::open(directory).unwrap();
    let [attempt]: [_; 1] = store.history().unwrap().try_into().unwrap();
    assert_eq!(attempt.state, "SUCCEEDED");
    assert_eq!(attempt.exit_code, Some(0));
    let row: (u32, i64) = store
        .connection
        .query_row(
            "SELECT json_extract(a.external_handle_json,'$.pid'),c.consumed_at_us
         FROM attempts a JOIN trusted_launch_claims c ON c.attempt_id=a.id WHERE a.id=?1",
            [&attempt.attempt_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(row.0.to_string(), marker);
    if let Some(owner) = owner {
        assert!(owner.status(Duration::from_secs(5)).success());
        assert_eq!(
            fs::read_to_string(install.join("owner-saw-consume")).unwrap(),
            attempt.attempt_id
        );
    }
}

#[test]
#[ignore = "Spawned by the real daemon, not a harness fixture child"]
fn native_child_entrypoint() {
    use crate::trusted_launch_transport::{
        Executable, ExpectedAck, child_exchange, child_receive_offer,
    };
    let exe = std::env::current_exe().unwrap();
    let install = exe.parent().unwrap();
    let pid = std::process::id();
    let mode = fs::read_to_string(install.join("mode")).unwrap();
    if mode == "crash-before-spawn" {
        fs::write(install.join("unexpected-spawn"), pid.to_string()).unwrap();
        return;
    }
    if mode == "no-grant" {
        fs::write(install.join("clean-child"), pid.to_string()).unwrap();
        return;
    }
    let directory = install.join("state");
    let evidence =
        Connection::open_with_flags(directory.join("state.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let trigger = if matches!(
        mode.as_str(),
        "scheduled" | "scheduled-restored" | "scheduled-owner" | "scheduled-invalid-owner"
    ) {
        "SCHEDULE"
    } else {
        "MANUAL"
    };
    // Derive the exact unspent tuple from the protected installation and this direct PID, not env or offer.
    let deadline = Instant::now() + Duration::from_secs(5);
    let (instance, workload, revision, execution, attempt, payload) = loop {
        let row = evidence.query_row(
            "SELECT i.value,e.workload_id,e.revision_id,e.id,a.id,c.payload_sha256
             FROM attempts a JOIN executions e ON e.id=a.execution_id JOIN workloads w ON w.id=e.workload_id
             JOIN trusted_launch_claims c ON c.attempt_id=a.id JOIN runtime_settings i ON i.key='instance_id'
             WHERE w.namespace='local' AND w.name='manual-example' AND w.current_revision_id=e.revision_id
             AND a.state='RUNNING' AND e.trigger_kind=?2 AND c.consumed_at_us IS NULL
             AND json_extract(a.external_handle_json,'$.pid')=?1",
            rusqlite::params![pid, trigger],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?)),
        );
        match row {
            Ok(row) => break row,
            Err(rusqlite::Error::QueryReturnedNoRows) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(error) => panic!("trusted receipt missing: {error}"),
        }
    };
    assert_eq!(payload, digest());
    let expected = serde_json::to_vec(&(
        instance, workload, revision, execution, &attempt, trigger, payload,
    ))
    .unwrap();
    let route = PathBuf::from(std::env::var_os("CRONHARBOR_TRUSTED_LAUNCH_ROUTE").unwrap());
    let parent_pin = Executable::pin(&exe).unwrap();
    if mode == "cancel" {
        let mut stream =
            child_receive_offer(&directory, &route, &parent_pin, deadline, &expected).unwrap();
        fs::write(install.join("offer-observed"), pid.to_string()).unwrap();
        // Hold the real authenticated channel but send no claim. The control socket must remain responsive.
        loop {
            match stream.read(&mut [0]) {
                Ok(0) => return,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                other => panic!("expected cancellation or stream closure, got {other:?}"),
            }
        }
    }
    let ack = if mode == "lost-ack" {
        ExpectedAck::Abandon
    } else if matches!(mode.as_str(), "owner-missing" | "owner-disconnected") {
        ExpectedAck::NoBytes
    } else {
        ExpectedAck::Frame
    };
    child_exchange(
        &directory,
        &route,
        &parent_pin,
        deadline,
        &expected,
        &expected,
        ack,
    )
    .unwrap();
    let consume_time = || {
        evidence
            .query_row(
                "SELECT consumed_at_us FROM trusted_launch_claims WHERE attempt_id=?1",
                [&attempt],
                |r| r.get::<_, Option<i64>>(0),
            )
            .unwrap()
    };
    if mode == "lost-ack" {
        // Both socket halves are already closed, but the verified direct child stays alive through consume.
        while consume_time().is_none() {
            assert!(
                Instant::now() < deadline,
                "closed peer's complete claim was never committed"
            );
            thread::sleep(Duration::from_millis(5));
        }
        fs::write(install.join("ack-lost-after-consume"), pid.to_string()).unwrap();
        // A separate real job must finish after consume and before this process can exit.
        while !install.join("release-trusted-child").is_file() {
            assert!(
                Instant::now() < deadline,
                "scheduler did not settle the proof job"
            );
            thread::sleep(Duration::from_millis(5));
        }
    } else {
        assert!(consume_time().is_some());
        let marker = if matches!(mode.as_str(), "owner-missing" | "owner-disconnected") {
            "owner-no-ack"
        } else {
            "ack-after-consume"
        };
        fs::write(install.join(marker), pid.to_string()).unwrap();
    }
}

#[test]
#[ignore = "separate owner process used by the real daemon fixture"]
fn owner_entrypoint() {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    use std::{
        io::Write,
        os::unix::{fs::PermissionsExt, net::UnixListener},
    };
    let exe = std::env::current_exe().unwrap();
    let install = exe.parent().unwrap();
    let path =
        PathBuf::from(std::env::var_os(crate::trusted_launch_transport::fixture::ROUTE).unwrap());
    let mode = std::env::var(crate::trusted_launch_transport::fixture::MODE).unwrap();
    assert_eq!(
        path,
        if mode == "scheduled-owner" {
            install.join("state/trusted-owner.sock")
        } else {
            install.join("owner.sock")
        }
    );
    let listener = UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(install.join("owner-ready"), []).unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let parent = nix::unistd::getppid().as_raw();
    let peer = getsockopt(&stream, PeerCredentials).unwrap();
    assert_eq!(
        (peer.pid(), peer.uid()),
        (parent, nix::unistd::geteuid().as_raw())
    );
    assert_eq!(fs::read_link(format!("/proc/{parent}/exe")).unwrap(), exe);
    let mut header = [0; 3];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(header[0], 1);
    let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
    assert!((1..=1021).contains(&len));
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes).unwrap();
    let (identity, worker_pid) = if mode == "scheduled-owner" {
        let (identity, expiry, pid, cutoff_ns): ([String; 7], i64, u32, i64) =
            serde_json::from_slice(&bytes).unwrap();
        assert!(expiry > crate::now_us());
        let raw = nix::time::ClockId::from_raw(nix::libc::CLOCK_MONOTONIC_RAW)
            .now()
            .unwrap();
        let remaining_ns = cutoff_ns - (raw.tv_sec() * 1_000_000_000 + raw.tv_nsec());
        assert!((1..=5_000_000_000).contains(&remaining_ns));
        (identity, Some(pid))
    } else {
        (serde_json::from_slice(&bytes).unwrap(), None)
    };
    let [_, _, _, execution, attempt, trigger, payload] = identity;
    assert_eq!(
        (trigger, payload),
        (
            (if mode == "scheduled-owner" {
                "SCHEDULE"
            } else {
                "MANUAL"
            })
            .into(),
            digest()
        )
    );
    let db = Connection::open_with_flags(
        install.join("state/state.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let spent: bool = db.query_row("SELECT c.consumed_at_us IS NOT NULL AND a.execution_id=?2 FROM trusted_launch_claims c JOIN attempts a ON a.id=c.attempt_id WHERE c.attempt_id=?1", [&attempt,&execution], |r|r.get(0)).unwrap();
    assert!(spent);
    if let Some(worker_pid) = worker_pid {
        let stored: u32 = db
            .query_row(
                "SELECT json_extract(external_handle_json,'$.pid') FROM attempts WHERE id=?1",
                [&attempt],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(worker_pid, stored);
    }
    fs::write(install.join("owner-saw-consume"), attempt).unwrap();
    if matches!(mode.as_str(), "owner-confirmed" | "scheduled-owner") {
        header[0] = 2;
        stream.write_all(&header).unwrap();
        stream.write_all(&bytes).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    }
    mark_completed();
}
