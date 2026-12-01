use super::*;

fn owner() -> Arc<Provider> {
    Arc::new(Provider {
        state: Mutex::new(State {
            closed: false,
            aborted: false,
            published: false,
            idle_sent: false,
            next: 2,
            lookups: HashMap::new(),
            notices: VecDeque::new(),
            leases: 0,
        }),
        changed: Notify::new(),
        admission: Arc::new(Semaphore::new(1)),
        timeout: Duration::from_secs(2),
        id: 1,
    })
}
fn lookup(
    owner: &Provider,
    deadline: tokio::time::Instant,
) -> Result<oneshot::Receiver<io::Result<AddressAnswer>>, Box<dyn Error>> {
    let (send, receive) = oneshot::channel();
    let permit = Arc::clone(&owner.admission).try_acquire_owned()?;
    owner
        .state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .lookups
        .insert(
            1,
            Lookup {
                reply: Some(send),
                permit,
                deadline,
            },
        );
    Ok(receive)
}

#[test]
fn construction_stamp_never_moves_the_deadline() -> Result<(), Box<dyn Error>> {
    let stamp = stamp().map_err(|_| "stamp failed")?;
    let first = deadline(stamp, Some(Duration::from_secs(1))).map_err(|_| "deadline failed")?;
    assert_eq!(
        first,
        deadline(stamp, Some(Duration::from_secs(1))).map_err(|_| "deadline changed")?
    );
    assert_eq!(
        deadline(stamp, None).map_err(|_| "missing TTL failed")?,
        None
    );
    assert!(deadline(u64::MAX, Some(Duration::from_secs(1))).is_err());
    assert!(deadline(stamp, Some(Duration::MAX)).is_err());
    assert!(answer(1, Vec::new(), Some(Duration::ZERO), stamp).is_err());
    assert!(answer(3, Vec::new(), None, stamp).is_ok());
    Ok(())
}

#[test]
fn failure_lease_outlives_each_shared_holder_and_releases_once() -> Result<(), Box<dyn Error>> {
    let owner = owner();
    let receive = lookup(&owner, tokio::time::Instant::now() + Duration::from_secs(2))?;
    assert!(owner.reply(1, Err(())).map_err(|_| "reply failed")?);
    let error = receive
        .blocking_recv()?
        .err()
        .ok_or("expected callback failure")?;
    let first = find(&error).ok_or("original lease missing")?;
    let second = Arc::clone(&first);
    drop(error);
    assert_eq!(
        owner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .leases,
        1
    );
    drop(first);
    assert!(owner.poll().is_none());
    drop(second);
    let notice = owner.poll().ok_or("release was lost")?;
    assert_eq!((notice.kind, notice.ticket, notice.observed), (3, 1, false));
    assert!(owner.poll().is_none());
    assert_eq!(owner.admission.available_permits(), 1);
    Ok(())
}

#[test]
fn stop_keeps_admission_until_actual_host_reply() -> Result<(), Box<dyn Error>> {
    let owner = owner();
    let receive = lookup(&owner, tokio::time::Instant::now() + Duration::from_secs(2))?;
    owner.stop();
    owner.stop();
    assert!(!owner.active(1));
    assert!(receive.blocking_recv().is_err());
    assert_eq!(owner.admission.available_permits(), 0);
    assert_eq!(owner.poll().ok_or("cancellation lost")?.kind, 2);
    assert!(owner.poll().is_none());
    assert!(
        !owner
            .reply(1, Err(()))
            .map_err(|_| "late handback failed")?
    );
    assert_eq!(owner.admission.available_permits(), 1);
    assert_eq!(owner.poll().ok_or("drained notice missing")?.kind, 4);
    assert!(owner.reply(1, Ok(None)).is_err());
    assert!(owner.reply(99, Ok(None)).is_err());
    Ok(())
}

#[test]
fn expired_queued_work_cannot_enter_or_return_success() -> Result<(), Box<dyn Error>> {
    let owner = owner();
    let receive = lookup(&owner, tokio::time::Instant::now() - Duration::from_secs(1))?;
    assert!(!owner.active(1));
    let stamp = stamp().map_err(|_| "stamp failed")?;
    let answer = answer(
        1,
        vec!["127.0.0.1".parse()?],
        Some(Duration::from_secs(30)),
        stamp,
    )
    .map_err(|_| "answer failed")?;
    assert!(
        !owner
            .reply(1, Ok(Some(answer)))
            .map_err(|_| "expired handback failed")?
    );
    assert!(receive.blocking_recv().is_err());
    assert_eq!(owner.admission.available_permits(), 1);
    Ok(())
}
