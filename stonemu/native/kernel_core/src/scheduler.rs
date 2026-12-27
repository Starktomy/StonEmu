//! One deterministic queue per guest address space. Host waits would stall Unicorn.
use pyo3::prelude::*;
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone)]
struct Wait {
    tid: u32,
    address: u64,
    mask: u32,
}

#[derive(Clone, Default)]
#[pyclass(module = "stonemu.kernel._kernel")]
pub struct RunQueue {
    runnable: VecDeque<u32>,
    waiting: VecDeque<Wait>,
    deadlines: BTreeMap<u32, (u32, u128)>,
    timers: BTreeMap<(u128, u64), ()>,
}

#[pymethods]
impl RunQueue {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn __deepcopy__(&self, _memo: &Bound<'_, PyAny>) -> Self {
        self.clone()
    }
    fn __bool__(&self) -> bool {
        !self.runnable.is_empty()
    }
    fn append(&mut self, tid: u32) {
        self.deadlines.remove(&tid);
        self.waiting.retain(|w| w.tid != tid);
        self.runnable.push_back(tid);
    }
    fn popleft(&mut self) -> Option<u32> {
        self.runnable.pop_front()
    }

    fn clear(&mut self) {
        *self = Self::default();
    }

    fn waiters(&self) -> BTreeMap<u64, Vec<u32>> {
        let mut queues = BTreeMap::<_, Vec<_>>::new();
        for w in &self.waiting {
            queues.entry(w.address).or_default().push(w.tid);
        }
        queues
    }

    fn park(&mut self, tid: u32, address: u64, mask: u32) {
        self.waiting.push_back(Wait { tid, address, mask });
    }

    fn wake(
        &mut self,
        address: u64,
        mask: u32,
        count: u32,
        target: u64,
        move_count: u32,
    ) -> (Vec<u32>, Vec<u32>) {
        let mut woken = Vec::new();
        let mut moved = Vec::new();
        self.waiting.retain(|wait| {
            if wait.address != address || wait.mask & mask == 0 {
                return true;
            }
            if woken.len() < count as usize {
                woken.push(wait.tid);
            } else if moved.len() < move_count as usize {
                moved.push(wait.clone());
            } else {
                return true;
            }
            false
        });
        let tids = moved.iter().map(|w| w.tid).collect();
        self.waiting.extend(moved.into_iter().map(|wait| Wait {
            address: target,
            ..wait
        }));
        (woken, tids)
    }
    fn deadline(&mut self, tid: u32, clock: u32, when: u128) {
        self.deadlines.insert(tid, (clock, when));
    }
    fn schedule(&mut self, when: u128, token: u64) {
        self.timers.insert((when, token), ());
    }
    fn due(&mut self, now: u128) -> Option<u64> {
        let (&(when, token), _) = self.timers.first_key_value()?;
        if when > now {
            return None;
        }
        self.timers.pop_first();
        Some(token)
    }
    fn expired(&self, clocks: [u128; 3]) -> Vec<u32> {
        self.deadlines
            .iter()
            .filter_map(|(&tid, &(clock, when))| (when <= now(clocks, clock)).then_some(tid))
            .collect()
    }
    fn delay(&self, clocks: [u128; 3]) -> Option<u128> {
        self.deadlines
            .values()
            .map(|&(clock, when)| when.saturating_sub(now(clocks, clock)))
            .chain(
                self.timers
                    .keys()
                    .next()
                    .map(|&(when, _)| when.saturating_sub(clocks[1])),
            )
            .min()
    }
}

fn now(clocks: [u128; 3], clock: u32) -> u128 {
    clocks[match clock {
        0 => 0,
        7 => 2,
        _ => 1,
    }]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn masked_wake_requeues_behind_existing_waiters() {
        let mut q = RunQueue::new();
        for (tid, key, mask) in [(1, 8, 1), (2, 8, 2), (3, 16, 2), (4, 8, 2)] {
            q.park(tid, key, mask);
        }
        assert_eq!(q.wake(8, 2, 1, 16, 1), (vec![2], vec![4]));
        assert_eq!(q.waiters()[&16], [3, 4]);
        assert_eq!(q.waiters()[&8], [1]);
        q.deadline(1, 7, 10);
        assert_eq!(q.delay([12, 15, 8]), Some(2));
        q.append(1);
        assert!(q.expired([12, 15, 18]).is_empty());
    }
}
