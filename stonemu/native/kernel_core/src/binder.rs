//! One driver instance per /dev/binder open description. Python owns Parcel
//! payloads and service callbacks, Rust owns ordering, handles and buffer spans.
use crate::syscall::contains;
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
    m.add_function(wrap_pyfunction!(binder_write, m)?)?;
    m.add_function(wrap_pyfunction!(binder_receive, m)?)?;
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

type Obj<'p> = Bound<'p, PyAny>;
const COMMAND_LIMIT: u64 = 1 << 20;
const BC_TRANSACTION: u32 = 0x40406300;
const BC_REPLY: u32 = 0x40406301;
const BC_TRANSACTION_SG: u32 = 0x40486311;
const BC_REPLY_SG: u32 = 0x40486312;
const BC_FREE_BUFFER: u32 = 0x40086303;
const BC_INCREFS: u32 = 0x40046304;
const BC_ACQUIRE: u32 = 0x40046305;
const BC_RELEASE: u32 = 0x40046306;
const BC_DECREFS: u32 = 0x40046307;
const BC_REQUEST_DEATH: u32 = 0x400c630e;
const BC_CLEAR_DEATH: u32 = 0x400c630f;

pub fn map(
    process: &Obj,
    m: &Obj,
    address: u64,
    size: u64,
    prot: u64,
    flags: u64,
    offset: u64,
) -> PyResult<i64> {
    if prot & !1 != 0 {
        return Ok(-1);
    }
    if !process.getattr("mapping")?.is_none() {
        return Ok(-16);
    }
    if !(1..=4 << 20).contains(&size) || flags & !0x4002 != 0 || flags & 2 == 0 || offset != 0 {
        return Ok(-22);
    }
    let opts = PyDict::new(m.py());
    opts.set_item("backing", "binder")?;
    opts.set_item("max_prot", 1)?;
    opts.set_item("hint", address)?;
    let base = match m.call_method("mmap_new", (size, prot, "/dev/binder"), Some(&opts)) {
        Err(e) if e.is_instance_of::<crate::syscall::ExecutionError>(m.py()) => return Ok(-12),
        v => v?.extract::<u64>()?,
    };
    process
        .getattr("driver")?
        .call_method1("map", (base, size))?;
    process.setattr("mapping", (base, size))?;
    Ok(base as i64)
}

pub fn ioctl(
    process: &Obj,
    m: &Obj,
    cmd: u32,
    arg: u64,
    explicit: bool,
    nonblocking: bool,
) -> PyResult<i64> {
    if process.getattr("closed")?.is_truthy()? {
        return Ok(-9);
    }
    match cmd {
        0xc0306201 => {
            return process
                .call_method1("_write_read", (arg, explicit, nonblocking))?
                .extract()
        }
        0x40046208 => {
            // The caller serializes non-transaction ioctls with the domain lock.
            let tid = process.getattr("android")?.getattr("_active_tid")?;
            process.call_method1("thread_exit", (tid,))?;
        }
        0xc0046209 => {
            if !contains(m, arg, 4, 2)? {
                return Ok(-14);
            }
            m.call_method1("write", (arg, PyBytes::new(m.py(), &8u32.to_le_bytes())))?;
        }
        0x40046205 | 0x40046210 => {
            if !contains(m, arg, 4, 1)? {
                return Ok(-14);
            }
            let value = u32::from_le_bytes(m.call_method1("read", (arg, 4))?.extract()?);
            if cmd == 0x40046205 {
                process.setattr("max_threads", value)?;
            } else if value <= 1 {
                process.setattr("spam_detection", value == 1)?;
            } else {
                return Ok(-22);
            }
        }
        _ => return Ok(-25),
    }
    Ok(0)
}

fn command(process: &Obj, m: &Obj, tid: u32, cmd: u32, addr: u64, pending: &Obj) -> PyResult<i32> {
    let driver = process.getattr("driver")?;
    let handle = || -> PyResult<u32> {
        Ok(u32::from_le_bytes(
            m.call_method1("read", (addr, 4))?.extract()?,
        ))
    };
    match cmd {
        BC_INCREFS..=BC_DECREFS => {
            return driver
                .call_method1(
                    "reference",
                    (
                        handle()?,
                        matches!(cmd, BC_ACQUIRE | BC_RELEASE),
                        matches!(cmd, BC_INCREFS | BC_ACQUIRE),
                    ),
                )?
                .extract()
        }
        0x40106308 | 0x40106309 | 0x40086310 => {}
        BC_FREE_BUFFER => {
            process.call_method1("_release_buffer", (m.call_method1("rq", (addr,))?,))?;
        }
        0x630b..=0x630d => {
            driver.call_method1("looper", (tid, cmd != 0x630d))?;
        }
        BC_REQUEST_DEATH | BC_CLEAR_DEATH => {
            let handle = handle()?;
            let cookie = m.call_method1("rq", (addr + 4,))?.extract::<u64>()?;
            let node = driver.call_method1("node", (handle,))?;
            if node.is_none() {
                return Ok(-22);
            }
            let request = cmd == BC_REQUEST_DEATH;
            if !driver
                .call_method1("death", (handle, cookie, request))?
                .is_truthy()?
            {
                return Ok(-22);
            }
            if !request || !node.getattr("alive")?.is_truthy()? {
                let reply: u32 = if request { 0x8008720f } else { 0x80087210 };
                let mut bytes = reply.to_le_bytes().to_vec();
                bytes.extend(cookie.to_le_bytes());
                process.call_method1("enqueue", (PyBytes::new(m.py(), &bytes), tid))?;
            }
        }
        BC_TRANSACTION | BC_TRANSACTION_SG | BC_REPLY | BC_REPLY_SG => {
            let extra = if matches!(cmd, BC_TRANSACTION_SG | BC_REPLY_SG) {
                Some(m.call_method1("rq", (addr + 64,))?.extract::<u64>()?)
            } else {
                None
            };
            let header = m.call_method1("read", (addr, 64))?.extract::<[u8; 64]>()?;
            let word = |i: usize| u64::from_le_bytes(header[i..i + 8].try_into().unwrap());
            let int = |i: usize| u32::from_le_bytes(header[i..i + 4].try_into().unwrap());
            let txn = (
                word(0),
                word(8),
                int(16),
                int(20),
                int(24) as i32,
                int(28),
                word(32),
                word(40),
                word(48),
                word(56),
            );
            if matches!(cmd, BC_TRANSACTION | BC_TRANSACTION_SG) {
                process.call_method1("_transact", (tid, txn, extra, pending))?;
            } else {
                process.call_method1("_reply", (tid, txn, extra))?;
            }
        }
        _ => return Ok(-22),
    }
    Ok(0)
}

fn state(m: &Obj, ptr: u64) -> PyResult<Result<[u64; 6], i32>> {
    if !contains(m, ptr, 48, 3)? {
        return Ok(Err(-14));
    }
    let raw = m.call_method1("read", (ptr, 48))?.extract::<[u8; 48]>()?;
    let fields = raw.as_chunks::<8>().0;
    let values = std::array::from_fn(|i| u64::from_le_bytes(fields[i]));
    let [wn, wpos, write, rn, rpos, read] = values;
    if wpos > wn || wn > COMMAND_LIMIT || rpos > rn || rn > COMMAND_LIMIT {
        return Ok(Err(-22));
    }
    if write.checked_add(wn).is_none() || read.checked_add(rn).is_none() {
        return Ok(Err(-14));
    }
    Ok(Ok(values))
}

#[pyfunction]
fn binder_write(process: &Obj, tid: u32, ptr: u64, pending: &Obj) -> PyResult<(i32, bool, bool)> {
    let m = process.getattr("android")?.getattr("m")?;
    let [wn, wpos, write, rn, rpos, read] = match state(&m, ptr)? {
        Ok(v) => v,
        Err(status) => return Ok((status, false, false)),
    };
    if wn > wpos && !contains(&m, write + wpos, wn - wpos, 1)?
        || rn > rpos && !contains(&m, read + rpos, rn - rpos, 2)?
    {
        return Ok((-14, false, false));
    }
    let (status, consumed) = binder_commands(process, tid, write, wpos, wn, pending)?;
    m.call_method1("wq", (ptr + 8, consumed))?;
    Ok((status, wn != 0, rn != 0))
}

#[pyfunction]
fn binder_receive(process: &Obj, tid: u32, ptr: u64) -> PyResult<Option<i32>> {
    let m = process.getattr("android")?.getattr("m")?;
    let [_, _, _, size, mut pos, base] = match state(&m, ptr)? {
        Ok(v) => v,
        Err(status) => return Ok(Some(status)),
    };
    let driver = process.getattr("driver")?;
    while pos < size {
        let entry = driver.call_method1("peek", (tid,))?;
        if entry.is_none() {
            break;
        }
        let own = entry.get_item(0)?;
        let item = entry.get_item(1)?;
        let payload = item.is_instance_of::<PyBytes>();
        let transaction = !payload && item.hasattr("parcel")?;
        let needed = if payload {
            item.len()? as u64
        } else if transaction {
            68
        } else {
            4
        };
        if needed > size - pos {
            break;
        }
        if !contains(&m, base + pos, needed, 2)? {
            return Ok(Some(-14));
        }
        let data = if payload {
            item.clone()
        } else if transaction {
            let result = match process.call_method1("_materialize", (&item, tid)) {
                Err(e) if e.is_instance_of::<PyValueError>(m.py()) => {
                    process.call_method1("_allocation_failure", (&item, tid))
                }
                result => result,
            };
            process
                .getattr("domain")?
                .call_method1("release_files", (item.getattr("parcel")?,))?;
            result?
        } else {
            driver.call_method1("finish", (tid, item.getattr("transaction")?))?;
            let cmd = item.getattr("command")?.extract::<u32>()?;
            PyBytes::new(m.py(), &cmd.to_le_bytes()).into_any()
        };
        let length = data.len()? as u64;
        if length > needed {
            return Err(PyValueError::new_err("oversized Binder command"));
        }
        driver.call_method1("consume", (tid, own))?;
        if length != 0 {
            m.call_method1("write", (base + pos, data))?;
            pos += length;
            if transaction && !item.getattr("reply")?.is_truthy()? {
                break;
            }
        }
    }
    if pos == 0 {
        return Ok(None);
    }
    m.call_method1("wq", (ptr + 32, pos))?;
    Ok(Some(0))
}

// Validate the write stream incrementally. A bad suffix does not roll back
// consumed commands or leave local transactions for an unrelated ioctl.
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
        let status = match command(process, &m, tid, cmd, addr + 4, pending) {
            Err(e) if e.is_instance_of::<PyValueError>(m.py()) => -22,
            result => result?,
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
