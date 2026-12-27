//! One driver instance per /dev/binder open description. Python owns Parcel
//! payloads and service callbacks, Rust owns ordering, handles and buffer spans.
use pyo3::{
    exceptions::PyValueError,
    gc::{PyTraverseError, PyVisit},
    prelude::*,
    types::{PyBytes, PyDict},
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

type Item = Py<PyAny>;
type Stack = BTreeMap<u32, Vec<Item>>;
const LIMIT: usize = 4096;

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<BinderDriver>()?;
    m.add_function(wrap_pyfunction!(binder_commands, m)?)?;
    Ok(())
}

#[derive(Default, Clone)]
struct Arena {
    free: BTreeMap<u64, u64>,
    used: BTreeMap<u64, u64>,
}
impl Arena {
    fn allocate(
        &mut self,
        amount: u64,
        mut valid: impl FnMut(u64, u64) -> PyResult<bool>,
    ) -> PyResult<u64> {
        let Some(size) = amount.max(8).checked_add(7).map(|x| x & !7) else {
            return Ok(0);
        };
        for (&start, &len) in &self.free {
            if len >= size && valid(start, size)? {
                self.free.remove(&start);
                if len > size {
                    self.free.insert(start + size, len - size);
                }
                self.used.insert(start, size);
                return Ok(start);
            }
        }
        Ok(0)
    }
    fn release(&mut self, mut start: u64) -> bool {
        let Some(mut len) = self.used.remove(&start) else {
            return false;
        };
        if let Some(right) = self.free.remove(&(start + len)) {
            len += right;
        }
        if let Some((&prev, &size)) = self.free.range(..start).next_back() {
            if prev + size == start {
                self.free.remove(&prev);
                start = prev;
                len += size;
            }
        }
        self.free.insert(start, len);
        true
    }
}

#[derive(Default)]
#[pyclass(module = "stonemu.kernel._kernel")]
struct BinderDriver {
    arena: Arena,
    handles: Vec<Item>,
    counts: BTreeMap<u32, [u32; 2]>,
    deaths: BTreeMap<u32, u64>,
    loopers: BTreeSet<u32>,
    queues: BTreeMap<Option<u32>, VecDeque<Item>>,
    outgoing: Stack,
    active: Stack,
}
#[pymethods]
impl BinderDriver {
    #[new]
    fn new(context: Item) -> Self {
        Self {
            handles: vec![context],
            ..Self::default()
        }
    }
    fn map(&mut self, base: u64, len: u64) -> PyResult<()> {
        if base == 0
            || base.checked_add(len).is_none()
            || !self.arena.used.is_empty()
            || !self.arena.free.is_empty()
        {
            return Err(PyValueError::new_err("invalid Binder mapping"));
        }
        self.arena.free.insert(base, len);
        Ok(())
    }
    fn allocate(&mut self, m: &Bound<'_, PyAny>, amount: u64) -> PyResult<u64> {
        self.arena.allocate(amount, |start, len| {
            let area = m.call_method1("_reservation", (start, len))?;
            Ok(!area.is_none()
                && area.get_item("backing")?.eq("binder")?
                && m.call_method1("contains", (start, len, 1))?.is_truthy()?)
        })
    }
    fn release(&mut self, start: u64) -> bool {
        self.arena.release(start)
    }
    fn buffers(&self) -> Vec<u64> {
        self.arena.used.keys().copied().collect()
    }
    fn handle(&mut self, node: Item) -> PyResult<(usize, bool)> {
        if let Some(id) = self.handles.iter().position(|n| n.is(&node)) {
            return Ok((id, false));
        }
        if self.handles.len() >= LIMIT {
            return Err(PyValueError::new_err("Binder handle table exhausted"));
        }
        self.handles.push(node);
        Ok((self.handles.len() - 1, true))
    }
    fn node(&self, py: Python<'_>, handle: usize) -> Option<Item> {
        self.handles.get(handle).map(|n| n.clone_ref(py))
    }
    fn reference(&mut self, handle: u32, strong: bool, add: bool) -> i32 {
        if handle as usize >= self.handles.len() {
            return -22;
        }
        let count = &mut self.counts.entry(handle).or_default()[strong as usize];
        *count = if add {
            count.saturating_add(1)
        } else {
            count.saturating_sub(1)
        };
        0
    }
    fn death(&mut self, handle: u32, cookie: u64, add: bool) -> bool {
        if add {
            self.deaths.insert(handle, cookie);
        } else if self.deaths.get(&handle) == Some(&cookie) {
            self.deaths.remove(&handle);
        } else {
            return false;
        }
        true
    }
    fn deaths(&self) -> BTreeMap<u32, u64> {
        self.deaths.clone()
    }
    fn looper(&mut self, tid: u32, enable: bool) {
        if enable {
            self.loopers.insert(tid);
        } else {
            self.loopers.remove(&tid);
        }
    }
    fn blocking(&self, tid: u32) -> bool {
        self.loopers.contains(&tid) || self.outgoing.contains_key(&tid)
    }
    fn queued(&self, tid: Option<u32>) -> usize {
        self.queues.get(&tid).map_or(0, VecDeque::len)
    }
    fn enqueue(&mut self, tid: Option<u32>, item: Item) -> PyResult<()> {
        let q = self.queues.entry(tid).or_default();
        if q.len() >= LIMIT {
            return Err(PyValueError::new_err("Binder queue exhausted"));
        }
        q.push_back(item);
        Ok(())
    }
    fn peek(&self, py: Python<'_>, tid: u32) -> Option<(bool, Item)> {
        if let Some(item) = self.queues.get(&Some(tid)).and_then(|q| q.front()) {
            return Some((true, item.clone_ref(py)));
        }
        let item = self.queues.get(&None)?.front()?;
        (self.loopers.contains(&tid) || item.bind(py).is_instance_of::<PyBytes>())
            .then(|| (false, item.clone_ref(py)))
    }
    fn consume(&mut self, tid: u32, own: bool) {
        let key = own.then_some(tid);
        if let Some(q) = self.queues.get_mut(&key) {
            q.pop_front();
            if q.is_empty() {
                self.queues.remove(&key);
            }
        }
    }
    fn wait(&mut self, tid: u32, call: Item) {
        self.outgoing.entry(tid).or_default().push(call);
    }
    fn finish(&mut self, tid: u32, call: Item) {
        if let Some(q) = self.outgoing.get_mut(&tid) {
            q.retain(|c| !c.is(&call));
            if q.is_empty() {
                self.outgoing.remove(&tid);
            }
        }
    }
    fn pending(&self, py: Python<'_>) -> Vec<(u32, Item)> {
        self.outgoing
            .iter()
            .flat_map(|(&tid, q)| q.iter().rev().map(move |v| (tid, v.clone_ref(py))))
            .collect()
    }
    fn enter(&mut self, tid: u32, call: Item) {
        self.active.entry(tid).or_default().push(call);
    }
    fn reply(&mut self, tid: u32) -> PyResult<Item> {
        let call = self
            .active
            .get_mut(&tid)
            .and_then(Vec::pop)
            .ok_or_else(|| PyValueError::new_err("Binder reply without transaction"))?;
        if self.active[&tid].is_empty() {
            self.active.remove(&tid);
        }
        Ok(call)
    }
    fn destination(&self, tid: u32, owner: &Bound<'_, PyAny>) -> PyResult<Option<u32>> {
        if let Some(q) = self.active.get(&tid) {
            for call in q.iter().rev() {
                let call = call.bind(owner.py());
                if call.getattr("sender")?.is(owner) {
                    return Ok(Some(call.getattr("tid")?.extract()?));
                }
            }
        }
        Ok(None)
    }
    fn exit(&mut self, tid: u32) -> (Vec<Item>, Vec<Item>) {
        self.loopers.remove(&tid);
        self.outgoing.remove(&tid);
        (
            self.queues.remove(&Some(tid)).unwrap_or_default().into(),
            self.active.remove(&tid).unwrap_or_default(),
        )
    }
    fn drain(&mut self) -> Vec<Item> {
        self.active.clear();
        self.outgoing.clear();
        self.handles.clear();
        std::mem::take(&mut self.queues)
            .into_values()
            .flatten()
            .collect()
    }
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        for obj in self
            .handles
            .iter()
            .chain(self.queues.values().flatten())
            .chain(self.active.values().flatten())
            .chain(self.outgoing.values().flatten())
        {
            visit.call(obj)?;
        }
        Ok(())
    }
    fn __clear__(&mut self) {
        *self = Self::default();
    }
    fn __deepcopy__(&self, py: Python<'_>, memo: &Bound<'_, PyDict>) -> PyResult<Self> {
        let copy = py.import("copy")?.getattr("deepcopy")?;
        let clone = |v: &Item| copy.call1((v, memo)).map(Bound::unbind);
        let mut out = Self {
            arena: self.arena.clone(),
            counts: self.counts.clone(),
            deaths: self.deaths.clone(),
            loopers: self.loopers.clone(),
            ..Self::default()
        };
        out.handles = self.handles.iter().map(clone).collect::<PyResult<_>>()?;
        for (k, q) in &self.queues {
            out.queues
                .insert(*k, q.iter().map(clone).collect::<PyResult<_>>()?);
        }
        for (src, dst) in [
            (&self.active, &mut out.active),
            (&self.outgoing, &mut out.outgoing),
        ] {
            for (k, q) in src {
                dst.insert(*k, q.iter().map(clone).collect::<PyResult<_>>()?);
            }
        }
        Ok(out)
    }
}

// Validate the write stream incrementally. A bad suffix does not roll back
// consumed commands or leave local transactions for an unrelated ioctl.
#[pyfunction]
fn binder_commands(
    process: &Bound<'_, PyAny>,
    tid: u32,
    base: u64,
    mut pos: u64,
    size: u64,
    pending: &Bound<'_, PyAny>,
) -> PyResult<(i32, u64)> {
    let m = process.getattr("android")?.getattr("m")?;
    while pos < size {
        if size - pos < 4 {
            return Ok((-22, pos));
        }
        let addr = base
            .checked_add(pos)
            .ok_or_else(|| PyValueError::new_err("Binder address overflow"))?;
        let cmd = u32::from_le_bytes(m.call_method1("read", (addr, 4))?.extract::<[u8; 4]>()?);
        let length = 4 + u64::from((cmd >> 16) & 0x3fff);
        if size - pos < length {
            return Ok((-22, pos));
        }
        let status = match process.call_method1("_handle_command", (tid, cmd, addr + 4, pending)) {
            Err(e) if e.is_instance_of::<PyValueError>(m.py()) => -22,
            result => result?.extract::<i32>()?,
        };
        if status != 0 {
            return Ok((status, pos));
        }
        pos += length;
    }
    Ok((0, pos))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binder_buffers_coalesce_and_skip_invalid_ranges() {
        let mut arena = Arena::default();
        arena.free.insert(4096, 4096);
        let addresses: Vec<_> = (0..3)
            .map(|_| arena.allocate(3, |_, _| Ok(true)).unwrap())
            .collect();
        assert_eq!(addresses, vec![4096, 4104, 4112]);
        assert!(arena.release(4096));
        assert_eq!(arena.allocate(8, |addr, _| Ok(addr != 4096)).unwrap(), 4120);
        for n in [4120, 4104, 4112] {
            assert!(arena.release(n));
        }
        assert!(!arena.release(4104));
        assert_eq!(arena.free, BTreeMap::from([(4096, 4096)]));
    }
}
