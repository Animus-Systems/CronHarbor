use super::*;
use crate::{
    application::execute,
    contracts::AppCommand,
    trusted_launch_transport::{
        Attempt, Executable, ExpectedAck, FixtureKnownConsume, child_exchange,
        fixture::{FIXTURE_BUDGET, MODE, OwnedChild, ROUTE, installed_fixture, mark_completed},
    },
};
use std::{
    env,
    io::{self, Write},
    os::unix::net::UnixStream,
};

const ENTRY: &str = "store::trusted_launch::tests::ipc::joined_entrypoint";
const EXPECTED: &str = "expected-tuple";
const EFFECT: &str = "child-observed-ack";
const PAYLOAD: &[u8] = b"disposable fixture request";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cut {
    None,
    CancelBeforeConsume,
    WithholdAfterCommit,
}

#[test]
fn real_child_ack_follows_committed_store_consume() {
    run(Cut::None);
}

#[test]
fn real_child_gets_no_ack_after_persisted_pre_consume_cancel() {
    run(Cut::CancelBeforeConsume);
}

#[test]
fn real_child_withheld_ack_leaves_same_ids_unknown_without_replay_on_reopen() {
    run(Cut::WithholdAfterCommit);
}

fn run(cut: Cut) {
    let install = installed_fixture();
    let mode = match cut {
        Cut::None => "ack",
        Cut::CancelBeforeConsume => "cancel",
        Cut::WithholdAfterCommit => "withhold",
    };
    assert!(
        OwnedChild::launch(&install.path().join("fixture"), ENTRY, mode, Path::new(""))
            .status(Duration::from_secs(20))
            .success(),
        "joined case {cut:?} failed"
    );
}

#[test]
#[ignore = "subprocess entrypoint, run by the real child / Store join tests"]
fn joined_entrypoint() {
    exercise_joined_entrypoint();
    mark_completed();
}

fn exercise_joined_entrypoint() {
    let exe = env::current_exe().unwrap();
    let install = exe.parent().unwrap();
    let pin_exe = Executable::pin(&exe).unwrap();
    let mode = env::var(MODE).unwrap();
    let cut = match mode.as_str() {
        "ack" => Cut::None,
        "cancel" => Cut::CancelBeforeConsume,
        "withhold" => Cut::WithholdAfterCommit,
        _ => panic!("unknown joined case"),
    };
    let route = PathBuf::from(env::var_os(ROUTE).unwrap());
    if !route.as_os_str().is_empty() {
        let expected = fs::read(install.join(EXPECTED)).unwrap();
        let ack = if cut == Cut::None {
            ExpectedAck::Frame
        } else {
            ExpectedAck::NoBytes
        };
        child_exchange(
            install,
            &route,
            &pin_exe,
            Instant::now() + FIXTURE_BUDGET,
            &expected,
            &expected,
            ack,
        )
        .expect("expected ACK disposition after the validated claim");
        if cut == Cut::None {
            fs::write(install.join(EFFECT), []).unwrap();
        }
        return;
    }

    let state_dir = install.join("state");
    let mut store = Store::open(&state_dir).unwrap();
    let mut manifest = Manifest::parse(include_str!("../../examples/one-shot.yaml")).unwrap();
    manifest.spec.execution.command = exe.to_str().unwrap().into();
    manifest.spec.execution.trusted_launch = Some(crate::config::TrustedLaunchOptIn {
        version: 1,
        payload_sha256: format!("{:x}", Sha256::digest(PAYLOAD)),
    });
    let revision_id = store.apply(&manifest, crate::now_us()).unwrap();
    let (workload_id, _, _) = store.manifest_for("local/manual-example").unwrap();
    let queue_run = |store: &mut Store, key: &str| {
        let result = execute(
            store,
            AppCommand::Run {
                id: workload_id.clone(),
                idempotency_key: key.into(),
            },
            None,
        )
        .unwrap();
        assert_eq!(result["state"], "ACCEPTED");
        result["id"].as_str().unwrap().to_owned()
    };
    let operation = queue_run(&mut store, "joined-original");
    let launch = store.claim_due(crate::now_us()).unwrap().unwrap();
    let blocked =
        (cut == Cut::WithholdAfterCommit).then(|| queue_run(&mut store, "joined-competing"));
    let identity = TrustedLaunchIdentity {
        instance_id: store.instance_id().unwrap(),
        workload_id: workload_id.clone(),
        revision_id,
        execution_id: launch.execution_id.clone(),
        attempt_id: launch.attempt_id.clone(),
        trigger: TrustedTrigger::Manual,
        payload_sha256: format!("{:x}", Sha256::digest(PAYLOAD)),
    };
    // Independently configure the fixture child from the chosen launch and payload,
    // never from the rendezvous locator, parent's offer or pending Store token.
    let expected = tuple(&identity);
    secure_file(&install.join(EXPECTED))
        .unwrap()
        .write_all(&expected)
        .unwrap();
    let evidence = Connection::open_with_flags(
        state_dir.join("state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let row = || {
        evidence.query_row(
            "SELECT a.state,json_extract(a.external_handle_json,'$.pid'),a.cancel_requested,c.consumed_at_us
             FROM attempts a JOIN trusted_launch_claims c ON c.attempt_id=a.id WHERE a.id=?1",
            [&launch.attempt_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<u32>>(1)?, r.get::<_, bool>(2)?, r.get::<_, Option<i64>>(3)?)),
        ).unwrap()
    };
    let attempt = Attempt::bind(install, FIXTURE_BUDGET).unwrap();
    let route = attempt.route().to_owned();
    let mut pending = store
        .start_trusted_requested(&launch, crate::now_us())
        .unwrap();
    assert_eq!(row(), ("START_REQUESTED".into(), None, false, None));
    let mut child = OwnedChild::launch(&exe, ENTRY, &mode, &route);
    let pid = child.0.id();
    store
        .trusted_running(&launch, &mut pending, pid, crate::now_us())
        .unwrap();
    assert_eq!(row(), ("RUNNING".into(), Some(pid), false, None));
    let offered = tuple(&pending.identity);
    let mut decision = None;
    let exchange = attempt.exchange(&mut child.0, &pin_exe, &offered, &expected, || {
        assert_eq!(row(), ("RUNNING".into(), Some(pid), false, None));
        assert!(!install.join(EFFECT).exists());
        if cut == Cut::CancelBeforeConsume {
            // Inject the committed flag, not the public Cancel command (its legacy
            // parser intentionally cannot accept this test-only pinned revision).
            let changed = store
                .connection
                .execute(
                    "UPDATE attempts SET cancel_requested=1 WHERE id=?1 AND state='RUNNING'",
                    [&launch.attempt_id],
                )
                .unwrap();
            assert_eq!(changed, 1);
            assert_eq!(row(), ("RUNNING".into(), Some(pid), true, None));
        }
        let at = crate::now_us();
        let result = consume(&mut store, &pending, &identity, pid, at).unwrap();
        decision = Some(result);
        match result {
            ClaimDecision::Denied => None,
            ClaimDecision::Fresh => {
                // A separate connection sees the exact committed timestamp while
                // exchange is still inside consume, before it can send an ACK.
                assert_eq!(row(), ("RUNNING".into(), Some(pid), false, Some(at)));
                Some(if cut == Cut::WithholdAfterCommit {
                    FixtureKnownConsume::WithholdAck
                } else {
                    FixtureKnownConsume::Ack
                })
            }
        }
    });
    if cut == Cut::CancelBeforeConsume {
        assert_eq!(
            exchange.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(decision, Some(ClaimDecision::Denied));
        assert_eq!(row(), ("RUNNING".into(), Some(pid), true, None));
    } else {
        exchange.unwrap();
        assert_eq!(decision, Some(ClaimDecision::Fresh));
    }
    assert!(
        child.status(FIXTURE_BUDGET).success(),
        "child failed at {cut:?}"
    );
    assert_eq!(install.join(EFFECT).exists(), cut == Cut::None);
    assert!(!route.parent().unwrap().exists());
    assert!(UnixStream::connect(&route).is_err());
    let committed = row().3;
    if cut != Cut::CancelBeforeConsume {
        assert!(committed.is_some());
        assert_eq!(
            consume(&mut store, &pending, &identity, pid, committed.unwrap()).unwrap(),
            ClaimDecision::Denied,
            "same Store and exact claim cannot consume twice"
        );
    }

    if let Some(blocked) = blocked {
        // Cut the fixture owner before normal exit handling. The child's clean
        // test exit is not grant evidence and is not supplied to Store::finish.
        drop(evidence);
        drop(store);
        let mut store = Store::open(&state_dir).unwrap();
        assert_eq!(store.instance_id().unwrap(), identity.instance_id);
        let inspect = execute(
            &mut store,
            AppCommand::Execution {
                id: launch.execution_id.clone(),
            },
            None,
        )
        .unwrap();
        assert_eq!(inspect["execution_id"], launch.execution_id);
        assert_eq!(inspect["attempt_id"], launch.attempt_id);
        assert_eq!(inspect["state"], "UNKNOWN");
        let op = execute(
            &mut store,
            AppCommand::Operation {
                id: operation.clone(),
            },
            None,
        )
        .unwrap();
        assert_eq!(op["id"], operation);
        assert_eq!(op["state"], "UNKNOWN");
        assert_eq!(op["error_code"], "RECONCILIATION_REQUIRED");
        let status = store.status(false).unwrap();
        assert_eq!(
            (status.active, status.unknown, status.paused),
            (1, 1, false)
        );
        assert!(!inspect.to_string().contains(&identity.payload_sha256));
        assert_eq!(consumed_at(&store), committed);
        assert_eq!(
            consume(&mut store, &pending, &identity, pid, committed.unwrap()).unwrap(),
            ClaimDecision::Denied
        );
        assert!(store.claim_due(crate::now_us()).unwrap().is_none());
        let queues = store
            .connection
            .query_row(
                "SELECT (SELECT count(*) FROM manual_queue),
                    (SELECT count(*) FROM manual_queue WHERE operation_id=?1),
                    (SELECT count(*) FROM retry_queue)",
                [&blocked],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            queues,
            (1, 1, 0),
            "only the competing operation remains queued"
        );
        let queued = execute(&mut store, AppCommand::Operation { id: blocked }, None).unwrap();
        assert_eq!(queued["state"], "ACCEPTED");
        assert_eq!(store.history().unwrap().len(), 1);
        assert!(!install.join(EFFECT).exists());
    }
}

fn tuple(identity: &TrustedLaunchIdentity) -> Vec<u8> {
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
    .unwrap()
}
