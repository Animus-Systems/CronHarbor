use super::*;
use crate::contracts::AppCommand;
use nix::{
    sys::signal::{Signal, kill},
    unistd::Pid,
};
use std::os::unix::{
    fs::{DirBuilderExt, PermissionsExt, symlink},
    process::ExitStatusExt,
};

fn await_event<T>(mut observe: impl FnMut() -> Option<T>, event: &str) -> T {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(value) = observe() {
            return value;
        }
        assert!(Instant::now() < deadline, "missing fixture event: {event}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn command(directory: &Path, command: AppCommand) -> Result<Value> {
    client(
        directory,
        Request::Execute {
            command: Box::new(command),
            token: None,
        },
    )
}

fn before_spawn_route(install: &Path, directory: &Path) -> PathBuf {
    await_event(
        || {
            let route = PathBuf::from(fs::read_to_string(install.join("before-spawn")).ok()?);
            if route.as_os_str().is_empty() {
                return None;
            }
            if route.parent()?.parent()? != directory {
                return None;
            }
            fs::symlink_metadata(&route)
                .ok()?
                .file_type()
                .is_socket()
                .then_some(route)
        },
        "pinned START_REQUESTED before any native spawn",
    )
}

fn kill_owner(original: &mut OwnedChild) {
    assert!(original.0.try_wait().unwrap().is_none());
    original.0.kill().unwrap();
    assert_eq!(
        original.0.wait().unwrap().signal(),
        Some(Signal::SIGKILL as i32)
    );
}

fn stop_owner(replacement: OwnedChild) {
    let pid = Pid::from_raw(i32::try_from(replacement.0.id()).unwrap());
    kill(pid, Signal::SIGTERM).unwrap();
    assert!(replacement.status(Duration::from_secs(5)).success());
}

#[test]
fn abrupt_owner_loss_before_spawn_retires_only_the_durable_route() {
    let install = installed_fixture();
    let exe = install.path().join("fixture");
    let directory = install.path().join("state");
    let mut original = OwnedChild::launch(&exe, PARENT, "crash-before-spawn", Path::new(""));
    let route = before_spawn_route(install.path(), &directory);
    let evidence =
        Connection::open_with_flags(directory.join("state.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let snapshot = || {
        evidence.query_row(
        "SELECT instance.value,e.id,a.id,o.id,a.state,a.external_handle_json,c.consumed_at_us,
                c.requested_at_us,c.expires_at_us,c.route_binding
         FROM operations o JOIN executions e ON e.id=o.execution_id JOIN attempts a ON a.execution_id=e.id
         JOIN trusted_launch_claims c ON c.attempt_id=a.id JOIN runtime_settings instance ON instance.key='instance_id'
         JOIN workloads w ON w.id=e.workload_id
         WHERE o.operation_kind='run' AND w.namespace='local' AND w.name='manual-example'", [],
        |r| Ok(((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?,
                r.get::<_, i64>(7)?, r.get::<_, i64>(8)?, r.get::<_, String>(9)?),
              r.get::<_, String>(4)?, r.get::<_, Option<String>>(5)?, r.get::<_, Option<i64>>(6)?)),
    ).unwrap()
    };
    let (identity, state, receipt, consumed) = snapshot();
    assert_eq!(
        (state.as_str(), receipt, consumed),
        ("START_REQUESTED", None, None)
    );
    let competing: String = evidence
        .query_row("SELECT operation_id FROM manual_queue", [], |r| r.get(0))
        .unwrap();
    let bound_route = fs::symlink_metadata(&route).unwrap();
    kill_owner(&mut original);
    let assert_stale_inert = || {
        let stale = fs::symlink_metadata(&route).unwrap();
        assert!(stale.file_type().is_socket());
        assert_eq!(
            (stale.dev(), stale.ino()),
            (bound_route.dev(), bound_route.ino())
        );
        assert!(
            matches!(UnixStream::connect(&route), Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused)
        );
    };
    assert_stale_inert();
    let unknown_dir = directory.join(format!("attempt-{}", uuid::Uuid::new_v4().simple()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&unknown_dir)
        .unwrap();
    let unknown = unknown_dir.join("launch.sock");
    drop(UnixListener::bind(&unknown).unwrap());
    fs::set_permissions(&unknown, fs::Permissions::from_mode(0o600)).unwrap();
    let unregistered = fs::symlink_metadata(&unknown).unwrap();
    let replacement = OwnedChild::launch(&exe, PARENT, "replacement", Path::new(""));
    let status = await_event(
        || command(&directory, AppCommand::Status).ok(),
        "replacement control socket",
    );
    assert_eq!(
        (status["active"].as_i64(), status["unknown"].as_i64()),
        (Some(1), Some(1))
    );
    assert_eq!(snapshot(), (identity.clone(), "UNKNOWN".into(), None, None));
    assert!(
        matches!(fs::symlink_metadata(&route), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
        "replacement left the exact committed route at startup"
    );
    assert!(!route.parent().unwrap().exists());
    let assert_unregistered_untouched = || {
        let actual = fs::symlink_metadata(&unknown).unwrap();
        assert!(actual.file_type().is_socket());
        assert_eq!(
            (actual.dev(), actual.ino()),
            (unregistered.dev(), unregistered.ino())
        );
    };
    assert_unregistered_untouched();
    let inspected = command(
        &directory,
        AppCommand::Execution {
            id: identity.1.clone(),
        },
    )
    .unwrap();
    assert_eq!(inspected["attempt_id"], identity.2);
    assert_eq!(inspected["state"], "UNKNOWN");
    let operation = command(
        &directory,
        AppCommand::Operation {
            id: identity.3.clone(),
        },
    )
    .unwrap();
    assert_eq!(operation["state"], "UNKNOWN");

    let proof = command(
        &directory,
        AppCommand::Run {
            id: "local/native-poll-proof".into(),
            idempotency_key: "recovery-proof".into(),
        },
    )
    .unwrap();
    assert_eq!(proof["state"], "ACCEPTED");
    let proof_id = proof["id"].as_str().unwrap();
    await_event(
        || {
            let result = command(
                &directory,
                AppCommand::Operation {
                    id: proof_id.into(),
                },
            )
            .ok()?;
            (result["state"] == "SUCCEEDED").then_some(())
        },
        "new owner dispatches independent legacy job",
    );
    let (queued, attempts): (i64, i64) = evidence
        .query_row(
            "SELECT (SELECT count(*) FROM manual_queue q JOIN operations o ON o.id=q.operation_id
                 WHERE o.id=?1 AND o.state='ACCEPTED'),
                (SELECT count(*) FROM attempts a JOIN executions e ON e.id=a.execution_id
                 JOIN workloads w ON w.id=e.workload_id WHERE w.namespace='local' AND w.name='manual-example')",
            [&competing],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((queued, attempts), (1, 1));
    assert!(!install.path().join("unexpected-spawn").exists());
    assert_unregistered_untouched();
    stop_owner(replacement);
    // The durable witness stays immutable; a second restart has no path to remove.
    let replacement = OwnedChild::launch(&exe, PARENT, "replacement", Path::new(""));
    await_event(
        || command(&directory, AppCommand::Status).ok(),
        "second replacement control socket",
    );
    assert!(!route.parent().unwrap().exists());
    assert_unregistered_untouched();
    stop_owner(replacement);
    assert_eq!(snapshot(), (identity, "UNKNOWN".into(), None, None));
    assert!(!install.path().join("unexpected-spawn").exists());
}

#[test]
fn restart_preserves_socket_with_replaced_inode() {
    assert_substituted_route_untouched(|route, _| {
        drop(UnixListener::bind(route).unwrap());
        fs::set_permissions(route, fs::Permissions::from_mode(0o600)).unwrap();
    });
}

#[test]
fn restart_preserves_symlink_at_recorded_socket_path() {
    assert_substituted_route_untouched(|route, held| symlink(held, route).unwrap());
}

fn assert_substituted_route_untouched(substitute: impl FnOnce(&Path, &Path)) {
    let install = installed_fixture();
    let exe = install.path().join("fixture");
    let directory = install.path().join("state");
    let mut original = OwnedChild::launch(&exe, PARENT, "crash-before-spawn", Path::new(""));
    let route = before_spawn_route(install.path(), &directory);
    let evidence =
        Connection::open_with_flags(directory.join("state.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let bound: String = evidence
        .query_row(
            "SELECT route_binding FROM trusted_launch_claims WHERE consumed_at_us IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&bound).unwrap()["basename"],
        route
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap(),
    );
    kill_owner(&mut original);
    let held = install.path().join("held-original.sock");
    fs::rename(&route, &held).unwrap();
    substitute(&route, &held);
    let fingerprint = |path| {
        let meta = fs::symlink_metadata(path).unwrap();
        (meta.file_type(), meta.dev(), meta.ino())
    };
    let expected = (fingerprint(&route), fingerprint(&held));
    assert_ne!(expected.0, expected.1);
    let replacement = OwnedChild::launch(&exe, PARENT, "replacement", Path::new(""));
    await_event(
        || command(&directory, AppCommand::Status).ok(),
        "replacement control socket with unverifiable route",
    );
    assert_eq!((fingerprint(&route), fingerprint(&held)), expected);
    stop_owner(replacement);
}
