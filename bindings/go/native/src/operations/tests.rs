use super::*;
use std::sync::atomic::AtomicBool;
use tokio::sync::Notify;

mod admission;
mod event_source;
mod header_hooks;
mod logical_hooks;
mod redirect_hooks;
mod response_info;
mod session_sharing;
mod sse;
mod state_transfer;
mod uploads;
mod websocket;

#[test]
fn identity_reports_native_package_without_allocating_a_handle()
-> Result<(), Box<dyn std::error::Error>> {
    let result: Value = serde_json::from_slice(&dispatch(br#"{"kind":"identity"}"#, &[]))?;
    assert_eq!(
        result["value"],
        json!({"abi": 2, "version": env!("CARGO_PKG_VERSION")})
    );
    assert!(result["error"].is_null());
    Ok(())
}

pub(super) fn test_global() -> Result<&'static Global, Failure> {
    Ok(Box::leak(Box::new(Global {
        state: Mutex::new(State::default()),
        ready: Condvar::new(),
        settled: Notify::new(),
        uploads: AtomicUsize::new(0),
        websocket_bytes: AtomicUsize::new(0),
        runtime: tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| Failure::new("runtime_unavailable"))?,
    })))
}

fn empty_owner() -> std::sync::Arc<BodyOwner> {
    std::sync::Arc::new(BodyOwner {
        client: 1,
        stream: Mutex::new(None),
        closed: AtomicBool::new(false),
        busy: AtomicBool::new(false),
        changed: Notify::new(),
        _upload: None,
        stream_upload: None,
    })
}

#[test]
fn panicking_task_publishes_one_terminal_failure() -> Result<(), Failure> {
    let global = test_global()?;
    let (id, cancel) = global.lock().reserve(Target::Read(20))?;
    global.spawn(id, cancel, async {
        tokio::task::yield_now().await;
        panic!("test operation panic");
    });
    let completion = global.wait()?;
    assert_eq!(completion.operation, id);
    assert!(matches!(
        completion.result,
        Err(Failure {
            kind: "internal",
            ..
        })
    ));
    assert!(global.lock().ready.is_empty());
    Ok(())
}

#[test]
fn releasing_client_reclaims_its_bodies_and_reads_without_other_clients() -> Result<(), Failure> {
    let mut closed_sources = Vec::new();
    let mut state = State::default();
    let first = empty_owner();
    let second = std::sync::Arc::new(BodyOwner {
        client: 2,
        stream: Mutex::new(None),
        closed: AtomicBool::new(false),
        busy: AtomicBool::new(false),
        changed: Notify::new(),
        _upload: None,
        stream_upload: None,
    });
    state.bodies.insert(20, std::sync::Arc::clone(&first));
    state.bodies.insert(21, std::sync::Arc::clone(&second));
    let (_first_read, mut first_cancel) = state.reserve(Target::Read(20))?;
    let (_second_read, mut second_cancel) = state.reserve(Target::Read(21))?;
    drop(state.release_client(1, &mut closed_sources));
    assert!(first.closed.load(Ordering::SeqCst));
    assert!(!second.closed.load(Ordering::SeqCst));
    assert!(!state.bodies.contains_key(&20));
    assert!(state.bodies.contains_key(&21));
    assert!(first_cancel.try_recv().is_ok());
    assert!(matches!(
        second_cancel.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    Ok(())
}

#[test]
fn maintenance_shares_ordinary_capacity_and_is_cancelled_with_its_client() -> Result<(), Failure> {
    let mut closed_sources = Vec::new();
    let mut state = State::default();
    let (_, mut cancelled) = state.reserve(Target::Maintenance(1))?;
    for _ in 1..MAX_HANDLES {
        state.reserve(Target::Request(2))?;
    }
    assert_eq!(
        state
            .reserve(Target::Maintenance(2))
            .err()
            .map(|error| error.kind),
        Some("capacity")
    );
    drop(state.release_client(1, &mut closed_sources));
    assert!(cancelled.try_recv().is_ok());
    // Cancellation keeps the reservation until native work has settled.
    assert_eq!(state.operations.len(), MAX_HANDLES);
    assert!(state.reserve(Target::Shutdown(2)).is_ok());
    Ok(())
}

#[test]
fn oversized_metadata_returns_typed_correlated_error_and_releases_head() -> Result<(), Failure> {
    let reply = encode(Ok(json!({"cookie":"x".repeat(MAX_METADATA)})));
    assert!(reply.len() < MAX_METADATA);
    assert_eq!(
        serde_json::from_slice::<Value>(&reply)
            .ok()
            .and_then(|value| value["error"]["kind"].as_str().map(str::to_owned)),
        Some("metadata_limit".to_owned())
    );
    let global = test_global()?;
    let owner = empty_owner();
    let id = global.lock().reserve(Target::Request(1))?.0;
    global.finish(
        id,
        Ok(Outcome::Head(Head {
            status: 200,
            protocol: "h1",
            effective_url: "http://localhost/".to_owned(),
            redirects_followed: 0,
            connection_setup_retries: 0,
            decoded_content_codings: Vec::new(),
            redirect_history: None,
            headers: vec![Header {
                name: "x".to_owned(),
                value: vec![255; MAX_METADATA],
                sensitive: false,
            }],
            body: owner,
        })),
    );
    let mut state = global.lock();
    assert!(state.bodies.is_empty());
    let completion = state
        .ready
        .pop_front()
        .ok_or_else(|| Failure::new("internal"))?
        .completion;
    let value: Value =
        serde_json::from_slice(&completion.metadata()).map_err(|_| Failure::new("internal"))?;
    assert_eq!(value["operation"], id);
    assert_eq!(value["error"]["kind"], "metadata_limit");
    assert_eq!(completion.data.len(), 0);
    Ok(())
}

#[test]
fn poisoned_state_terminates_pending_operations_with_their_ids() -> Result<(), Failure> {
    let global = test_global()?;
    let (id, mut receiver) = global.lock().reserve(Target::Request(1))?;
    let _panic = std::panic::catch_unwind(|| {
        let _state = global
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        panic!("test poison");
    });
    let state = global.lock();
    assert!(state.failed);
    assert!(receiver.try_recv().is_ok());
    let queued = state
        .ready
        .front()
        .ok_or_else(|| Failure::new("internal"))?;
    let metadata: Value = serde_json::from_slice(&queued.completion.metadata())
        .map_err(|_| Failure::new("internal"))?;
    assert_eq!(metadata["operation"], id);
    assert_eq!(metadata["error"]["kind"], "internal");
    Ok(())
}

#[test]
fn shutdown_has_reserved_capacity_and_cancelled_work_keeps_its_slot() -> Result<(), Failure> {
    let mut closed_sources = Vec::new();
    let mut state = State::default();
    let mut receivers = Vec::new();
    for _ in 0..MAX_HANDLES {
        receivers.push(state.reserve(Target::Request(1))?);
    }
    assert_eq!(
        state
            .reserve(Target::Request(1))
            .err()
            .map(|error| error.kind),
        Some("capacity")
    );
    let (shutdown, _receiver) = state.reserve(Target::Shutdown(1))?;
    assert!(state.operations.contains_key(&shutdown));
    assert_eq!(
        state
            .reserve(Target::Shutdown(1))
            .err()
            .map(|error| error.kind),
        Some("shutdown_in_progress")
    );
    let (cancelled, mut receiver) = receivers.remove(0);
    state.cancel(cancelled, &mut closed_sources);
    assert!(receiver.try_recv().is_ok());
    assert_eq!(state.operations.len(), MAX_HANDLES + 1);
    assert!(
        state
            .operations
            .get(&cancelled)
            .is_some_and(|operation| operation.abandoned)
    );
    let mut shutdowns = State::default();
    for client in 0..MAX_HANDLES as u64 {
        let (id, _receiver) = shutdowns.reserve(Target::Shutdown(client))?;
        shutdowns.cancel(id, &mut closed_sources);
    }
    assert_eq!(
        shutdowns
            .reserve(Target::Shutdown(MAX_HANDLES as u64))
            .err()
            .map(|error| error.kind),
        Some("capacity")
    );
    Ok(())
}

#[test]
fn abandoned_delivered_heads_release_body_and_upload_custody() -> Result<(), Failure> {
    let mut closed_sources = Vec::new();
    let global = test_global()?;
    let first = global.upload(MAX_UPLOAD)?;
    let second = global.upload(MAX_UPLOAD)?;
    assert_eq!(
        global.upload(1).err().map(|error| error.kind),
        Some("capacity")
    );
    assert_eq!(
        global.upload(MAX_UPLOAD + 1).err().map(|error| error.kind),
        Some("upload_limit")
    );
    drop(second);
    let owner = std::sync::Arc::new(BodyOwner {
        client: 1,
        stream: Mutex::new(None),
        closed: AtomicBool::new(false),
        busy: AtomicBool::new(false),
        changed: Notify::new(),
        _upload: Some(first),
        stream_upload: None,
    });
    let id = {
        let mut state = global.state.lock().map_err(|_| Failure::new("internal"))?;
        state.reserve(Target::Request(1))?.0
    };
    global.finish(
        id,
        Ok(Outcome::Head(Head {
            status: 200,
            protocol: "h1",
            effective_url: "http://localhost/".to_owned(),
            redirects_followed: 0,
            connection_setup_retries: 0,
            decoded_content_codings: Vec::new(),
            redirect_history: None,
            headers: Vec::new(),
            body: std::sync::Arc::clone(&owner),
        })),
    );
    // Taking a completion does not transfer its body: only host Ack does.
    let completion = global
        .lock()
        .ready
        .pop_front()
        .ok_or_else(|| Failure::new("internal"))?
        .completion;
    assert!(completion.metadata().len() <= MAX_METADATA);
    {
        let mut state = global.state.lock().map_err(|_| Failure::new("internal"))?;
        assert_eq!(state.bodies.len(), 1);
        state.cancel(id, &mut closed_sources);
        assert!(state.bodies.is_empty());
        assert!(state.operations.is_empty());
    }
    assert!(owner.closed.load(Ordering::SeqCst));
    assert_eq!(global.uploads.load(Ordering::SeqCst), MAX_UPLOAD);
    drop(owner);
    assert_eq!(global.uploads.load(Ordering::SeqCst), 0);
    Ok(())
}
