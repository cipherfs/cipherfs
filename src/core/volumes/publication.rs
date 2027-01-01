//! Metadata publication over all online volumes, with joined completion.
use super::*;

pub(super) fn publish<T: Sync>(
    volumes: &[T],
    write: impl Fn(&T) -> ObjectStoreResult<PutResult> + Sync,
) -> ObjectStoreResult<PutResult> {
    let mut result = PutResult::AlreadyPresent;
    // Join a complete bounded batch before inspecting its errors. No worker can
    // publish after this function returns, including cancellation/error paths.
    // A failed batch prevents submission of any later batch.
    for batch in volumes.chunks(4) {
        if batch.len() == 1 {
            if write(&batch[0])? != PutResult::AlreadyPresent {
                result = PutResult::Created;
            }
            continue;
        }
        let outcomes = std::thread::scope(|scope| {
            let mut workers = Vec::with_capacity(batch.len());
            let mut spawn_error = None;
            for volume in batch {
                let write = &write;
                match std::thread::Builder::new()
                    .name("cfs-volume-meta".into())
                    .spawn_scoped(scope, move || write(volume))
                {
                    Ok(worker) => workers.push(worker),
                    Err(error) => {
                        spawn_error = Some(error);
                        break;
                    }
                }
            }
            let mut outcomes: Vec<_> = workers
                .into_iter()
                .map(|worker| {
                    worker.join().unwrap_or(Err(ObjectStoreError::Transport(
                        "Volume metadata publication worker panicked",
                    )))
                })
                .collect();
            if let Some(error) = spawn_error {
                outcomes.push(Err(error.into()));
            }
            outcomes
        });
        // Stable volume order selects the error, independent of completion order.
        for outcome in outcomes {
            if outcome? != PutResult::AlreadyPresent {
                result = PutResult::Created;
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    };

    #[test]
    fn metadata_publications_overlap_with_a_fixed_four_volume_bound() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let entered = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new((0..10).map(|_| AtomicUsize::new(0)).collect::<Vec<_>>());
        let (sender, receiver) = mpsc::channel();
        let worker = {
            let (gate, entered, active, peak, calls) = (
                gate.clone(),
                entered.clone(),
                active.clone(),
                peak.clone(),
                calls.clone(),
            );
            std::thread::spawn(move || {
                publish(&(0..10).collect::<Vec<_>>(), |index| {
                    calls[*index].fetch_add(1, Ordering::SeqCst);
                    let running = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(running, Ordering::SeqCst);
                    entered.fetch_add(1, Ordering::SeqCst);
                    if *index < 4 {
                        sender.send(()).unwrap();
                        let (lock, wake) = &*gate;
                        let mut released = lock.lock().unwrap();
                        while !*released {
                            released = wake.wait(released).unwrap();
                        }
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok(PutResult::Created)
                })
            })
        };
        let mut overlapping = 0;
        for _ in 0..4 {
            if receiver
                .recv_timeout(std::time::Duration::from_secs(2))
                .is_err()
            {
                break;
            }
            overlapping += 1;
        }
        {
            let (lock, wake) = &*gate;
            *lock.lock().unwrap() = true;
            wake.notify_all();
        }
        assert_eq!(worker.join().unwrap().unwrap(), PutResult::Created);
        assert_eq!(
            overlapping, 4,
            "first four independent volumes must overlap"
        );
        assert_eq!(peak.load(Ordering::SeqCst), 4);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert_eq!(entered.load(Ordering::SeqCst), 10);
        assert!(calls.iter().all(|calls| calls.load(Ordering::SeqCst) == 1));
    }

    #[test]
    fn failure_joins_submitted_writes_and_prevents_later_batches() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let calls = Arc::new((0..8).map(|_| AtomicUsize::new(0)).collect::<Vec<_>>());
        let (entered_sender, entered) = mpsc::channel();
        let (result_sender, result) = mpsc::channel();
        let worker = {
            let (gate, calls) = (gate.clone(), calls.clone());
            std::thread::spawn(move || {
                let outcome = publish(&(0..8).collect::<Vec<_>>(), |index| {
                    calls[*index].fetch_add(1, Ordering::SeqCst);
                    if *index == 0 {
                        return Err(ObjectStoreError::Integrity);
                    }
                    entered_sender.send(()).unwrap();
                    let (lock, wake) = &*gate;
                    let mut released = lock.lock().unwrap();
                    while !*released {
                        released = wake.wait(released).unwrap();
                    }
                    Ok(PutResult::Created)
                });
                result_sender.send(outcome).unwrap();
            })
        };
        let mut submitted = 0;
        for _ in 0..3 {
            if entered
                .recv_timeout(std::time::Duration::from_secs(2))
                .is_err()
            {
                break;
            }
            submitted += 1;
        }
        let premature = result.try_recv();
        {
            let (lock, wake) = &*gate;
            *lock.lock().unwrap() = true;
            wake.notify_all();
        }
        worker.join().unwrap();
        assert_eq!(submitted, 3);
        assert!(matches!(premature, Err(mpsc::TryRecvError::Empty)));
        assert!(matches!(
            result.recv().unwrap(),
            Err(ObjectStoreError::Integrity)
        ));
        assert!(
            calls[..4]
                .iter()
                .all(|calls| calls.load(Ordering::SeqCst) == 1)
        );
        assert!(
            calls[4..]
                .iter()
                .all(|calls| calls.load(Ordering::SeqCst) == 0)
        );
    }

    #[test]
    fn mixed_and_idempotent_results_remain_distinct() {
        assert_eq!(
            publish(&[0, 1, 2, 3, 4], |_| Ok(PutResult::AlreadyPresent)).unwrap(),
            PutResult::AlreadyPresent
        );
        assert_eq!(
            publish(&[0, 1, 2, 3, 4], |index| Ok(if *index == 2 {
                PutResult::Created
            } else {
                PutResult::AlreadyPresent
            }))
            .unwrap(),
            PutResult::Created
        );
        assert_eq!(
            publish::<usize>(&[], |_| panic!("empty publication submitted work")).unwrap(),
            PutResult::AlreadyPresent
        );
    }
}
