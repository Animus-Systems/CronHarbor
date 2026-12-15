use super::{EndState, Launch, Outcome, Result, RunningProcess, Store, unknown_outcome};
use crate::{
    store::trusted_launch::{ClaimDecision, PendingTrustedLaunch, handoff_budget},
    trusted_launch_transport::{Attempt, Executable, ParentEvent, ParentPoll, retire_stale_route},
};
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

pub(super) enum Handoff {
    Active(Box<Active>),
    Refused,
    Aborted,
    Uncertain,
    AckWriteUnconfirmed,
    Granted,
}

pub(super) struct Active {
    pending: PendingTrustedLaunch,
    transport: ParentPoll,
    consumed: bool,
}

pub(super) fn retire_recovered_routes(store: &Store) -> Result<()> {
    store.for_stale_trusted_route(|binding| {
        // Missing or unverifiable paths do not change launch recovery evidence.
        let _ = retire_stale_route(&store.directory, binding);
    })
}

pub(super) fn dispatch(
    store: &mut Store,
    launch: &Launch,
    shutdown: &AtomicBool,
    #[cfg(test)] before_native_spawn: Option<&dyn Fn(&Path)>,
) -> Result<Option<(RunningProcess, Handoff)>> {
    let (attempt, executable) = match Attempt::bind(&store.directory, handoff_budget(launch))
        .and_then(|route| {
            Executable::pin(Path::new(&launch.manifest.spec.execution.command))
                .map(|pin| (route, pin))
        }) {
        Ok(prepared) => prepared,
        Err(_) => {
            store.reject_before_start(launch, crate::now_us())?;
            return Ok(None);
        }
    };
    store.retain_logs()?;
    let binding = attempt.durable_route(&store.directory).ok();
    let mut pending =
        match store.start_trusted_requested_with_route(launch, crate::now_us(), binding.as_deref())
        {
            Ok(pending) => pending,
            Err(error) if error.code == "STATE_CONFLICT" => {
                store.reject_before_start(launch, crate::now_us())?;
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
    let route = attempt.route().to_owned();
    let transport = match pending
        .wire_identity()
        .ok()
        .and_then(|wire| ParentPoll::new(attempt, executable, &wire).ok())
    {
        Some(transport) => transport,
        None => {
            store.finish(launch, &Outcome::rejected(), crate::now_us())?;
            return Ok(None);
        }
    };
    // A disposable daemon test can stop at the committed cut without leaving an orphan.
    #[cfg(test)]
    if let Some(at_cut) = before_native_spawn {
        at_cut(&route);
    }
    let stopped = shutdown.load(Ordering::Relaxed) || store.cancel_requested(&launch.attempt_id)?;
    if stopped || !transport.unexpired() || !pending.valid_at(crate::now_us()) {
        let mut outcome = Outcome::rejected();
        if stopped {
            outcome.state = EndState::Cancelled;
            outcome.error_code = Some(if shutdown.load(Ordering::Relaxed) {
                "DAEMON_SHUTDOWN"
            } else {
                "CANCELLED_BY_OPERATOR"
            });
        }
        store.finish(launch, &outcome, crate::now_us())?;
        return Ok(None);
    }
    let process =
        match RunningProcess::spawn_trusted(launch, store, &route, &transport.executable_path()) {
            Ok(process) => process,
            Err(error) => {
                let outcome = if error.code == "TERMINATION_UNCONFIRMED" {
                    unknown_outcome("TERMINATION_UNCONFIRMED")
                } else {
                    Outcome::rejected()
                };
                store.finish(launch, &outcome, crate::now_us())?;
                return Ok(None);
            }
        };
    let handoff = match store.trusted_running(launch, &mut pending, process.pid(), crate::now_us())
    {
        Ok(()) => Handoff::Active(Box::new(Active {
            pending,
            transport,
            consumed: false,
        })),
        Err(error) if error.code == "STATE_CONFLICT" => Handoff::Refused,
        Err(_) => Handoff::Uncertain,
    };
    Ok(Some((process, handoff)))
}

impl Handoff {
    pub(super) fn poll(
        &mut self,
        process: &mut RunningProcess,
        store: &mut Store,
        cancel: bool,
        shutdown: &AtomicBool,
    ) {
        let Self::Active(active) = self else { return };
        let stopped = || cancel || shutdown.load(Ordering::Relaxed);
        let live_window = || !stopped() && active.pending.valid_at(crate::now_us());
        let no_ack = if active.consumed {
            Self::Uncertain
        } else if stopped() {
            Self::Aborted
        } else {
            Self::Refused
        };
        if !live_window() {
            *self = no_ack;
            return;
        }
        match active
            .transport
            .poll(process.child_for_trusted_handoff(), live_window)
        {
            Ok(ParentEvent::Pending) => {}
            Ok(ParentEvent::ClaimReady(pid)) => {
                if stopped() {
                    *self = Self::Aborted;
                } else if !active.transport.unexpired() {
                    *self = Self::Refused;
                } else {
                    match store.consume_verified_child(&active.pending, pid, || {
                        (!stopped() && active.transport.unexpired()).then(crate::now_us)
                    }) {
                        Ok(ClaimDecision::Fresh) => {
                            active.consumed = true;
                            if active.transport.permit_ack().is_err() {
                                *self = Self::Uncertain;
                            }
                        }
                        Ok(ClaimDecision::Denied) => *self = Self::Refused,
                        Err(_) => *self = Self::Uncertain,
                    }
                }
            }
            Ok(ParentEvent::AckWritten) => *self = Self::Granted,
            Ok(ParentEvent::AckWriteFailed) => *self = Self::AckWriteUnconfirmed,
            Err(_) => *self = no_ack,
        }
    }

    pub(super) fn fence(&self, outcome: &mut Outcome) {
        let uncertain = match self {
            Self::AckWriteUnconfirmed => Some("TRUSTED_ACK_WRITE_UNCONFIRMED"),
            Self::Uncertain => Some("RECONCILIATION_REQUIRED"),
            Self::Active(active) if active.consumed => Some("RECONCILIATION_REQUIRED"),
            _ => None,
        };
        if let Some(code) = uncertain {
            outcome.state = EndState::Unknown;
            outcome.error_code = Some(code);
        } else if outcome.state != EndState::Unknown {
            match self {
                Self::Aborted => {
                    outcome.state = EndState::Cancelled;
                    outcome.error_code = Some("CANCELLED_BY_OPERATOR");
                }
                Self::Active(_) | Self::Refused => {
                    if !matches!(outcome.state, EndState::Cancelled | EndState::TimedOut) {
                        outcome.state = EndState::Failed;
                        outcome.error_code = Some("TRUSTED_LAUNCH_NOT_GRANTED");
                    }
                }
                Self::Granted | Self::Uncertain | Self::AckWriteUnconfirmed => {}
            }
        }
    }
}
