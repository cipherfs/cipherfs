//! Coordinate a complete exchange with native volume maintenance.
use crate::sync::{ObjectStoreError, ObjectStoreResult};
use cipherfs::core::{StoreId, index::VaultId};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::Duration;

#[derive(Default)]
struct State {
    exchanges: usize,
    maintenance: bool,
    waiting_maintenance: usize,
}
#[derive(Default)]
struct Gate {
    state: Mutex<State>,
    changed: Condvar,
}
struct Entry {
    vault: VaultId,
    store: StoreId,
    gate: Weak<Gate>,
}
static GATES: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

fn poisoned() -> ObjectStoreError {
    ObjectStoreError::Transport("Volume topology coordination lock poisoned")
}
fn gate(vault: VaultId, store: StoreId) -> ObjectStoreResult<Arc<Gate>> {
    let mut entries = GATES.lock().map_err(|_| poisoned())?;
    entries.retain(|entry| entry.gate.strong_count() != 0);
    if let Some(gate) = entries
        .iter()
        .find(|entry| entry.vault == vault && entry.store == store)
        .and_then(|entry| entry.gate.upgrade())
    {
        return Ok(gate);
    }
    let gate = Arc::new(Gate::default());
    entries.push(Entry {
        vault,
        store,
        gate: Arc::downgrade(&gate),
    });
    Ok(gate)
}

pub(crate) struct ExchangeLease(Arc<Gate>);
impl Drop for ExchangeLease {
    fn drop(&mut self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.exchanges -= 1;
        self.0.changed.notify_all();
    }
}
pub(crate) fn exchange(
    vault: VaultId,
    store: StoreId,
    mut cancelled: impl FnMut() -> bool,
) -> ObjectStoreResult<ExchangeLease> {
    let gate = gate(vault, store)?;
    let mut state = gate.state.lock().map_err(|_| poisoned())?;
    loop {
        if cancelled() {
            return Err(ObjectStoreError::Transport(
                "Volume topology exchange cancelled",
            ));
        }
        if !state.maintenance && state.waiting_maintenance == 0 {
            state.exchanges += 1;
            break;
        }
        // Closing a Vault can revoke its source without a transport callback.
        // Recheck cancellation while waiting; no I/O deadline is extended.
        state = gate
            .changed
            .wait_timeout(state, Duration::from_millis(50))
            .map_err(|_| poisoned())?
            .0;
    }
    drop(state);
    Ok(ExchangeLease(gate))
}

pub(crate) struct MaintenanceLease(Arc<Gate>);
impl Drop for MaintenanceLease {
    fn drop(&mut self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.maintenance = false;
        self.0.changed.notify_all();
    }
}
pub(crate) fn maintenance(vault: VaultId, store: StoreId) -> ObjectStoreResult<MaintenanceLease> {
    let gate = gate(vault, store)?;
    let mut state = gate.state.lock().map_err(|_| poisoned())?;
    state.waiting_maintenance += 1;
    while state.maintenance || state.exchanges != 0 {
        state = gate.changed.wait(state).map_err(|_| poisoned())?;
    }
    state.waiting_maintenance -= 1;
    state.maintenance = true;
    drop(state);
    Ok(MaintenanceLease(gate))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    };

    #[test]
    fn cancelled_exchange_does_not_wait_for_maintenance_to_finish() {
        let vault = VaultId::random();
        let store = StoreId::random();
        let held = maintenance(vault, store).unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let signal = cancelled.clone();
        let (done, observed) = mpsc::channel();
        let (waiting, entered) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut announced = false;
            let result = exchange(vault, store, || {
                let cancelled = signal.load(Ordering::Acquire);
                if !announced && !cancelled {
                    waiting.send(()).unwrap();
                    announced = true;
                }
                cancelled
            });
            done.send(result.is_err()).unwrap();
        });
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        cancelled.store(true, Ordering::Release);
        let result = observed.recv_timeout(Duration::from_secs(1));
        drop(held);
        worker.join().unwrap();
        assert!(result.unwrap());
    }
}
