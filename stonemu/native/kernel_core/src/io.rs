//! Guest file tables and poll sources. A record is shared across dup and Binder.
//! Descriptor flags belong to the slot. The backing object survives slot reuse.
use crate::{
    syscall::{contains, Unsupported},
    wait,
};
use pyo3::{
    exceptions::PyKeyError,
    gc::{PyTraverseError, PyVisit},
    prelude::*,
    types::{PyBytes, PyDict},
};
use std::collections::{BTreeMap, VecDeque};
const LIMIT: u64 = 1 << 20;
const CAP: usize = 65536;
const READ: u32 = 0x41;
const WRITE: u32 = 0x104;
const HUP: u32 = 16;
const ERR: u32 = 8;
const ONESHOT: u32 = 1 << 30;
const POLLNVAL: u32 = 0x20;
const MAX_POLL_FDS: u64 = 16384;
const MAX: u64 = u64::MAX - 1;

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<FileTable>()?;
    m.add_class::<Pipe>()?;
    m.add_class::<Poll>()?;
    m.add_function(wrap_pyfunction!(counter_io, m)?)?;
    Ok(())
}

#[derive(Default)]
#[pyclass(mapping, module = "stonemu.kernel._kernel")]
pub(crate) struct FileTable {
    slots: BTreeMap<u64, (Py<PyDict>, u8)>,
}

#[pymethods]
impl FileTable {
    #[new]
    fn new() -> Self {
        Self::default()
    }
    fn __len__(&self) -> usize {
        self.slots.len()
    }
    fn __contains__(&self, fd: u64) -> bool {
        self.slots.contains_key(&fd)
    }
    fn __getitem__(&self, py: Python<'_>, fd: u64) -> PyResult<Py<PyDict>> {
        Ok(self
            .slots
            .get(&fd)
            .ok_or_else(|| PyKeyError::new_err(fd))?
            .0
            .clone_ref(py))
    }
    fn __setitem__(&mut self, py: Python<'_>, fd: u64, record: Py<PyDict>) -> PyResult<()> {
        let flags = record
            .bind(py)
            .get_item("flags")?
            .map(|f| f.extract::<u64>())
            .transpose()?
            .unwrap_or(0);
        self.slots.insert(fd, (record, ((flags >> 19) & 1) as u8));
        Ok(())
    }
    fn __delitem__(&mut self, fd: u64) -> PyResult<()> {
        self.slots
            .remove(&fd)
            .ok_or_else(|| PyKeyError::new_err(fd))?;
        Ok(())
    }
    fn __iter__<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        self.keys().into_pyobject(py)?.call_method0("__iter__")
    }
    fn keys(&self) -> Vec<u64> {
        self.slots.keys().copied().collect()
    }
    fn values(&self, py: Python<'_>) -> Vec<Py<PyDict>> {
        self.slots.values().map(|r| r.0.clone_ref(py)).collect()
    }
    fn items(&self, py: Python<'_>) -> Vec<(u64, Py<PyDict>)> {
        self.slots
            .iter()
            .map(|(&fd, r)| (fd, r.0.clone_ref(py)))
            .collect()
    }
    #[pyo3(signature=(fd,default=None))]
    fn get(&self, py: Python<'_>, fd: u64, default: Option<Py<PyAny>>) -> Option<Py<PyAny>> {
        self.slots
            .get(&fd)
            .map(|r| r.0.clone_ref(py).into_any())
            .or(default)
    }
    fn set_flags(&mut self, fd: u64, flags: u8) -> PyResult<()> {
        self.slots
            .get_mut(&fd)
            .ok_or_else(|| PyKeyError::new_err(fd))?
            .1 = flags;
        Ok(())
    }
    fn flags(&self, fd: u64) -> i32 {
        self.slots.get(&fd).map_or(-9, |r| i32::from(r.1))
    }
    pub(crate) fn vacant(&self, low: u64, limit: u64) -> u64 {
        let mut n = low;
        for &fd in self.slots.range(low..).map(|(k, _)| k) {
            if n != fd || n >= limit {
                break;
            }
            n += 1;
        }
        n
    }
    fn duplicate(&mut self, py: Python<'_>, fd: u64, low: u64, fixed: bool, cloexec: bool) -> i32 {
        let Some(record) = self.slots.get(&fd) else {
            return -9;
        };
        if low >= LIMIT {
            return if fixed { -9 } else { -22 };
        }
        if fixed && low == fd {
            return -22;
        }
        let dst = if fixed {
            low
        } else {
            self.vacant(low.max(10), LIMIT)
        };
        if dst >= LIMIT {
            return -24;
        }
        self.slots
            .insert(dst, (record.0.clone_ref(py), u8::from(cloexec)));
        dst as i32
    }
    fn has_alias(&self, file: &Bound<'_, PyDict>) -> bool {
        self.slots.values().any(|slot| slot.0.is(file))
    }
    fn seek(&self, py: Python<'_>, fd: u64, offset: u64, whence: u64) -> PyResult<i64> {
        let Some(slot) = self.slots.get(&fd) else {
            return Ok(-9);
        };
        let file = slot.0.bind(py);
        if file
            .get_item("flags")?
            .is_some_and(|v| v.extract::<u64>().unwrap_or(0) & 0x200000 != 0)
        {
            return Ok(-9);
        }
        if file.contains("pipe")? || file.contains("eventfd")? || file.contains("epoll")? {
            return Ok(-29);
        }
        if file.contains("directory")? {
            if whence != 0 || offset != 0 {
                return Ok(-22);
            }
            file.set_item("dir_index", 0)?;
            return Ok(0);
        }
        let data = file
            .get_item("file")?
            .ok_or_else(|| PyKeyError::new_err("file"))?;
        let length = if data.contains("ashmem")? {
            data.get_item("ashmem")?
                .get_item("size")?
                .extract::<i64>()?
        } else if data.contains("device")? {
            return Ok(0);
        } else {
            data.get_item("content")?.len()? as i64
        };
        let base = match whence {
            0 => 0,
            1 => file.as_any().get_item("position")?.extract()?,
            2 => length,
            _ => return Ok(-22),
        };
        let Some(pos) = base.checked_add(offset as i64) else {
            return Ok(-22);
        };
        if !(0..=length.max(16 << 20)).contains(&pos) {
            return Ok(-22);
        }
        file.set_item("position", pos)?;
        file.set_item("eof", false)?;
        Ok(pos)
    }
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        for (obj, _) in self.slots.values() {
            visit.call(obj)?;
        }
        Ok(())
    }
    fn __clear__(&mut self) {
        self.slots.clear();
    }
    fn __deepcopy__(&self, py: Python<'_>, memo: &Bound<'_, PyDict>) -> PyResult<Py<Self>> {
        let copy = py.import("copy")?.getattr("deepcopy")?;
        let out = Py::new(py, Self::new())?;
        for (&fd, (obj, flags)) in &self.slots {
            let file = copy.call1((obj, memo))?.extract()?;
            out.borrow_mut(py).slots.insert(fd, (file, *flags));
        }
        Ok(out)
    }
}

#[derive(Clone, Default)]
#[pyclass(module = "stonemu.kernel._kernel")]
pub(crate) struct Pipe {
    bytes: VecDeque<u8>,
    packets: Option<VecDeque<usize>>,
    #[pyo3(get, set)]
    read_closed: bool,
    #[pyo3(get, set)]
    write_closed: bool,
}
#[pymethods]
impl Pipe {
    #[new]
    pub(crate) fn new(packet: bool) -> Self {
        Self {
            packets: packet.then(VecDeque::new),
            ..Self::default()
        }
    }
    fn __deepcopy__(&self, _memo: &Bound<'_, PyAny>) -> Self {
        self.clone()
    }
    fn send(&mut self, data: &[u8]) -> i32 {
        if self.read_closed {
            return -32;
        }
        if data.len() > CAP - self.bytes.len()
            || self.packets.as_ref().is_some_and(|p| p.len() >= 64)
        {
            return -11;
        }
        if let Some(p) = &mut self.packets {
            p.push_back(data.len());
        }
        self.bytes.extend(data);
        data.len() as i32
    }
    fn recv<'p>(&mut self, py: Python<'p>, size: usize) -> Option<Bound<'p, PyBytes>> {
        if size == 0 {
            return Some(PyBytes::new(py, &[]));
        }
        let len = match &mut self.packets {
            Some(p) => p.pop_front(),
            None => (!self.bytes.is_empty()).then_some(size.min(self.bytes.len())),
        };
        let Some(len) = len else {
            return self.write_closed.then(|| PyBytes::new(py, &[]));
        };
        let result = PyBytes::new(py, &self.bytes.make_contiguous()[..len.min(size)]);
        self.bytes.drain(..len);
        Some(result)
    }
}
impl Pipe {
    fn readiness(&self, read: bool) -> u32 {
        if read {
            let buffered =
                !self.bytes.is_empty() || self.packets.as_ref().is_some_and(|q| !q.is_empty());
            (if buffered { READ } else { 0 }) | (if self.write_closed { HUP } else { 0 })
        } else {
            let full =
                self.bytes.len() >= CAP || self.packets.as_ref().is_some_and(|q| q.len() >= 64);
            (if full { 0 } else { WRITE }) | (if self.read_closed { ERR } else { 0 })
        }
    }
}

fn counter(file: &Bound<'_, PyAny>, value: Option<u64>) -> PyResult<(i32, u64)> {
    let prev = file.get_item("eventfd")?.extract::<u64>()?;
    let (new, result) = match value {
        Some(u64::MAX) => return Ok((-22, 0)),
        Some(v) if v > MAX - prev => return Ok((-11, 0)),
        Some(v) => (prev + v, 0),
        None if prev == 0 => return Ok((-11, 0)),
        None if file.get_item("semaphore")?.is_truthy()? => (prev - 1, 1),
        None => (0, prev),
    };
    file.set_item("eventfd", new)?;
    Ok((8, result))
}

struct Watch {
    fd: u64,
    file: Py<PyDict>,
    events: u32,
    data: u64,
    enabled: bool,
}

#[derive(Default)]
#[pyclass(module = "stonemu.kernel._kernel")]
struct Poll {
    watches: VecDeque<Watch>,
}

fn dict_get<'p>(file: &Bound<'p, PyAny>, key: &str) -> PyResult<Option<Bound<'p, PyAny>>> {
    let value = file.call_method1("get", (key,))?;
    if value.is_none() {
        Ok(None)
    } else {
        Ok(Some(value))
    }
}

fn host_epoll_bits(bits: u32) -> u32 {
    let mut out = 0u32;
    if bits & 1 != 0 {
        out |= READ;
    }
    if bits & 4 != 0 {
        out |= WRITE;
    }
    if bits & 8 != 0 {
        out |= ERR;
    }
    if bits & 16 != 0 {
        out |= HUP;
    }
    out
}

fn readiness(file: &Bound<'_, PyAny>) -> PyResult<u32> {
    if let Some(host) = dict_get(file, "host")? {
        let bits: u32 = host.call_method0("readiness")?.extract()?;
        return Ok(host_epoll_bits(bits));
    }
    if let Some(proxy) = dict_get(file, "dns_proxy")? {
        let bits: u32 = proxy.call_method0("readiness")?.extract()?;
        return Ok(host_epoll_bits(bits));
    }
    if let Some(value) = dict_get(file, "eventfd")? {
        let value = value.extract::<u64>()?;
        return Ok((if value > 0 { READ } else { 0 }) | (if value < MAX { WRITE } else { 0 }));
    }
    let pipe = file.get_item("pipe")?;
    let mut bits = pipe
        .extract::<PyRef<'_, Pipe>>()?
        .readiness(dict_get(file, "read")?.is_some_and(|v| v.is_truthy().unwrap_or(false)));
    if let Some(outgoing) = dict_get(file, "write_pipe")? {
        bits |= outgoing.extract::<PyRef<'_, Pipe>>()?.readiness(false);
    }
    Ok(bits)
}

impl Poll {
    fn prune(&mut self, py: Python<'_>) -> PyResult<()> {
        for i in (0..self.watches.len()).rev() {
            if self.watches[i].file.bind(py).contains("poll_closed")? {
                self.watches.remove(i);
            }
        }
        Ok(())
    }
}
#[pymethods]
impl Poll {
    #[new]
    fn new() -> Self {
        Self::default()
    }
    fn __len__(&self) -> usize {
        self.watches.len()
    }
    fn first(&self, py: Python<'_>) -> Option<Py<PyDict>> {
        self.watches.front().map(|w| w.file.clone_ref(py))
    }
    fn watches(&self, file: &Bound<'_, PyDict>) -> bool {
        self.watches.iter().any(|w| w.enabled && w.file.is(file))
    }
    fn has_host(&self, py: Python<'_>) -> PyResult<bool> {
        for watch in &self.watches {
            if !watch.enabled {
                continue;
            }
            if dict_get(watch.file.bind(py), "host")?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn host_sockets(&self, py: Python<'_>) -> PyResult<Vec<(Py<PyAny>, u32)>> {
        let mut result = Vec::new();
        for watch in &self.watches {
            if !watch.enabled {
                continue;
            }
            let Some(host) = dict_get(watch.file.bind(py), "host")? else {
                continue;
            };
            let socket = host.call_method0("selectable")?;
            if socket.is_none() {
                continue;
            }
            let mut events = 0u32;
            if watch.events & (1 | 0x40) != 0 {
                events |= 1;
            }
            if watch.events & (4 | 0x100) != 0 {
                events |= 4;
            }
            if events != 0 {
                result.push((socket.unbind(), events));
            }
        }
        Ok(result)
    }
    fn control(
        &mut self,
        py: Python<'_>,
        op: u64,
        fd: u64,
        file: Py<PyDict>,
        events: u32,
        data: u64,
    ) -> PyResult<i32> {
        self.prune(py)?;
        let entry = self
            .watches
            .iter()
            .position(|w| w.fd == fd && w.file.is(&file));
        match (op, entry) {
            (1, Some(_)) => return Ok(-17),
            (1, None) if self.watches.len() >= 1024 => return Ok(-28),
            (2 | 3, None) => return Ok(-2),
            (2, Some(i)) => {
                self.watches.remove(i);
                return Ok(0);
            }
            (1 | 3, _) => {}
            _ => return Ok(-22),
        }
        if events & !(READ | WRITE | ERR | HUP | ONESHOT) != 0 {
            return Err(Unsupported::new_err(format!(
                "epoll event flags {events:#x}"
            )));
        }
        let watch = Watch {
            fd,
            file,
            events,
            data,
            enabled: true,
        };
        if let Some(i) = entry {
            self.watches[i] = watch
        } else {
            self.watches.push_back(watch)
        }
        Ok(0)
    }
    fn collect(&mut self, m: &Bound<'_, PyAny>, output: u64, count: usize) -> PyResult<i32> {
        self.prune(m.py())?;
        let mut selected = Vec::new();
        let mut bytes = Vec::new();
        for (i, w) in self.watches.iter().enumerate() {
            if !w.enabled {
                continue;
            }
            let bits = readiness(w.file.bind(m.py()).as_any())? & (w.events | ERR | HUP);
            if bits != 0 {
                selected.push(i);
                bytes.extend((bits as u64).to_le_bytes());
                bytes.extend(w.data.to_le_bytes());
                if selected.len() == count {
                    break;
                }
            }
        }
        if !selected.is_empty() {
            if !m
                .call_method1("contains", (output, bytes.len(), 2))?
                .is_truthy()?
            {
                return Ok(-14);
            }
            m.call_method1("write", (output, PyBytes::new(m.py(), &bytes)))?;
            for (n, &i) in selected.iter().enumerate() {
                if let Some(mut w) = self.watches.remove(i - n) {
                    w.enabled = w.events & ONESHOT == 0;
                    self.watches.push_back(w);
                }
            }
        }
        Ok(selected.len() as i32)
    }
    fn __deepcopy__(&self, py: Python<'_>, memo: &Bound<'_, PyDict>) -> PyResult<Self> {
        let copy = py.import("copy")?.getattr("deepcopy")?;
        let mut out = Self::new();
        for w in &self.watches {
            out.watches.push_back(Watch {
                file: copy.call1((&w.file, memo))?.extract()?,
                ..*w
            });
        }
        Ok(out)
    }
}

type Obj<'p> = Bound<'p, PyAny>;
const NONBLOCK: u64 = 0x800;
const CLOEXEC: u64 = 0x80000;

#[pyfunction]
pub(crate) fn counter_io(a: &Obj, file: &Obj, ptr: u64, size: u64, write: bool) -> PyResult<i32> {
    if size < 8 {
        return Ok(-22);
    }
    let m = a.getattr("m")?;
    if !contains(&m, ptr, 8, if write { 1 } else { 2 })? {
        return Ok(-14);
    }
    let data = if write {
        Some(m.call_method1("rq", (ptr,))?.extract()?)
    } else {
        None
    };
    let (status, value) = counter(file, data)?;
    if status == -11 && file.get_item("flags")?.extract::<u64>()? & NONBLOCK == 0 {
        return Err(Unsupported::new_err(if write {
            "blocking eventfd write requires an in-process consumer"
        } else {
            "blocking eventfd read requires an in-process producer"
        }));
    }
    if !write && status > 0 {
        m.call_method1("wq", (ptr, value))?;
    }
    Ok(status)
}

fn poll_bits_for_row(a: &Obj, row: &Obj) -> PyResult<u32> {
    for key in ["host", "dns_proxy"] {
        let value = row.call_method1("get", (key,))?;
        if !value.is_none() {
            let bits: u32 = value.call_method0("readiness")?.extract()?;
            return Ok(bits & 0x3f);
        }
    }
    if !row.call_method1("get", ("eventfd",))?.is_none() {
        let value: u64 = row.get_item("eventfd")?.extract()?;
        let mut bits = READ;
        if value == 0 {
            bits = 0;
        }
        if value < MAX {
            bits |= WRITE;
        }
        let mut poll_bits = 0u32;
        if bits & 1 != 0 {
            poll_bits |= 1;
        }
        if bits & 4 != 0 {
            poll_bits |= 4;
        }
        return Ok(poll_bits);
    }
    if !row.call_method1("get", ("pipe",))?.is_none() {
        let bits = readiness(row)?;
        let mut poll_bits = 0u32;
        if bits & 1 != 0 {
            poll_bits |= 1;
        }
        if bits & 4 != 0 {
            poll_bits |= 4;
        }
        if bits & ERR != 0 {
            poll_bits |= 8;
        }
        if bits & HUP != 0 {
            poll_bits |= 16;
        }
        return Ok(poll_bits);
    }
    let flags = row.call_method1("get", ("flags", 0))?.extract::<u64>()?;
    if flags & 0x200000 != 0 {
        return Ok(POLLNVAL);
    }
    if row.call_method1("get", ("socket", false))?.is_truthy()? {
        return Ok(0);
    }
    if !row.call_method1("get", ("file",))?.is_none() {
        return Ok(1 | 4);
    }
    let _ = a;
    Ok(0)
}

fn evaluate_poll(a: &Obj, m: &Obj, _ptr: u64, snapshot: &[u8]) -> PyResult<(usize, Vec<u8>)> {
    let py = m.py();
    let fds = a.getattr("fds")?;
    let mut output = snapshot.to_vec();
    let mut ready = 0usize;
    let count = snapshot.len() / 8;
    for index in 0..count {
        let offset = index * 8;
        let fd = i32::from_le_bytes(snapshot[offset..offset + 4].try_into().unwrap()) as i64;
        let events = u16::from_le_bytes(snapshot[offset + 4..offset + 6].try_into().unwrap());
        if fd < 0 {
            output[offset + 6..offset + 8].copy_from_slice(&0u16.to_le_bytes());
            continue;
        }
        let row = fds.call_method1("get", (fd as u64,))?;
        let revents = if row.is_none() {
            POLLNVAL
        } else {
            poll_bits_for_row(a, &row)? & (u32::from(events) | 8 | 16 | POLLNVAL)
        } as u16;
        if revents != 0 {
            ready += 1;
        }
        output[offset + 6..offset + 8].copy_from_slice(&revents.to_le_bytes());
    }
    let _ = py;
    Ok((ready, output))
}

fn ppoll_syscall(
    a: &Obj,
    m: &Obj,
    fds_ptr: u64,
    nfds: u64,
    timeout_ptr: u64,
    sigmask: u64,
    sigsetsize: u64,
    explicit: bool,
) -> PyResult<i64> {
    let py = m.py();
    if nfds > MAX_POLL_FDS {
        return Ok(-72);
    }
    if sigmask != 0 {
        if sigsetsize != 8 {
            return Ok(-22);
        }
        return Err(Unsupported::new_err(
            "ppoll with a temporary signal mask is not modeled",
        ));
    }
    let bytes = nfds * 8;
    if bytes > 0 && !contains(m, fds_ptr, bytes, 3)? {
        return Ok(-14);
    }
    let snapshot: Vec<u8> = if bytes > 0 {
        m.call_method1("read", (fds_ptr, bytes))?
            .extract::<Vec<u8>>()?
    } else {
        Vec::new()
    };
    let timeout_ns: Option<u64> = if timeout_ptr != 0 {
        let duration = wait::timespec(m, timeout_ptr)?;
        if duration < 0 {
            return Ok(duration as i64);
        }
        if duration > u64::MAX as i128 {
            return Ok(-22);
        }
        Some(duration as u64)
    } else {
        None
    };
    let (ready, output) = evaluate_poll(a, m, fds_ptr, &snapshot)?;
    if ready > 0 || timeout_ns == Some(0) {
        if bytes > 0 {
            m.call_method1("write", (fds_ptr, PyBytes::new(py, &output)))?;
        }
        return Ok(ready as i64);
    }
    if bytes > 0 {
        m.call_method1("write", (fds_ptr, PyBytes::new(py, &output)))?;
    }
    let scheduler = a.getattr("scheduler")?;
    if scheduler.is_none() {
        return Err(Unsupported::new_err(
            "blocking ppoll requires a native task scheduler",
        ));
    }
    let fds = a.getattr("fds")?;
    let mut host_backed = false;
    for index in 0..(nfds as usize) {
        let offset = index * 8;
        let fd = i32::from_le_bytes(snapshot[offset..offset + 4].try_into().unwrap()) as i64;
        if fd < 0 {
            continue;
        }
        let row = fds.call_method1("get", (fd as u64,))?;
        if row.is_none() {
            continue;
        }
        if !row.call_method1("get", ("host",))?.is_none() {
            host_backed = true;
            break;
        }
    }
    let state = PyDict::new(py);
    state.set_item("fds_ptr", fds_ptr)?;
    state.set_item("snapshot", PyBytes::new(py, &snapshot))?;
    state.set_item("host_backed", host_backed)?;
    let deadline = if host_backed {
        state.set_item("timeout_ns", timeout_ns)?;
        state.set_item("timeout_result", 0)?;
        None
    } else if let Some(ns) = timeout_ns {
        Some(wait::now(&scheduler, 1)?.saturating_add(ns as u128))
    } else {
        None
    };
    wait::block(&scheduler, "poll", &state, 1, deadline, explicit)?;
    Ok(0)
}

#[pyfunction]
pub fn retry_poll_wait(s: &Obj, task: &Obj) -> PyResult<Option<i64>> {
    let wait = task.getattr("wait")?;
    if wait.is_none() || !wait.get_item("kind")?.eq("poll")? {
        return Ok(None);
    }
    let a = s.getattr("android")?;
    let m = s.getattr("machine")?;
    let ptr: u64 = wait.get_item("fds_ptr")?.extract()?;
    let snapshot_obj = wait.get_item("snapshot")?;
    let snapshot = snapshot_obj.extract::<Vec<u8>>()?;
    let (ready, output) = evaluate_poll(&a, &m, ptr, &snapshot)?;
    if ready == 0 {
        return Ok(None);
    }
    if !snapshot.is_empty() {
        m.call_method1("write", (ptr, PyBytes::new(m.py(), &output)))?;
    }
    Ok(Some(ready as i64))
}

fn select_bits(bytes: &[u8], fd: u32) -> bool {
    bytes
        .get((fd / 8) as usize)
        .is_some_and(|byte| byte & (1 << (fd % 8)) != 0)
}
fn select_set(bytes: &mut [u8], fd: u32) {
    bytes[(fd / 8) as usize] |= 1 << (fd % 8);
}
fn select_evaluate(
    a: &Obj,
    nfds: u32,
    rbits: &[u8],
    wbits: &[u8],
    ebits: &[u8],
) -> PyResult<(i64, Vec<u8>, Vec<u8>, Vec<u8>)> {
    let len = rbits.len();
    let mut out_r = vec![0u8; len];
    let mut out_w = vec![0u8; len];
    let mut out_e = vec![0u8; len];
    let fds = a.getattr("fds")?;
    let mut count = 0i64;
    for fd in 0..nfds {
        let want_r = select_bits(rbits, fd);
        let want_w = select_bits(wbits, fd);
        let want_e = select_bits(ebits, fd);
        if !want_r && !want_w && !want_e {
            continue;
        }
        let row = fds.call_method1("get", (fd as u64,))?;
        if row.is_none() || row.call_method1("get", ("flags", 0))?.extract::<u64>()? & 0x200000 != 0
        {
            return Ok((-9, vec![0; len], vec![0; len], vec![0; len]));
        }
        let bits = poll_bits_for_row(a, &row)?;
        if want_r && bits & (1 | 8 | 16) != 0 {
            select_set(&mut out_r, fd);
            count += 1;
        }
        if want_w && bits & (4 | 8 | 16) != 0 {
            select_set(&mut out_w, fd);
            count += 1;
        }
        if want_e && bits & 8 != 0 {
            select_set(&mut out_e, fd);
            count += 1;
        }
    }
    Ok((count, out_r, out_w, out_e))
}
fn read_select_set(m: &Obj, ptr: u64, len: usize) -> PyResult<Result<Vec<u8>, i64>> {
    if ptr == 0 || len == 0 {
        return Ok(Ok(vec![0; len]));
    }
    if !contains(m, ptr, len as u64, 3)? {
        return Ok(Err(-14));
    }
    Ok(Ok(m
        .call_method1("read", (ptr, len as u64))?
        .extract::<Vec<u8>>()?))
}
fn write_select_set(m: &Obj, ptr: u64, bytes: &[u8]) -> PyResult<i64> {
    if ptr == 0 || bytes.is_empty() {
        return Ok(0);
    }
    if !contains(m, ptr, bytes.len() as u64, 2)? {
        return Ok(-14);
    }
    m.call_method1("write", (ptr, PyBytes::new(m.py(), bytes)))?;
    Ok(0)
}
fn write_select_outputs(
    m: &Obj,
    rp: u64,
    rb: &[u8],
    wp: u64,
    wb: &[u8],
    ep: u64,
    eb: &[u8],
) -> PyResult<i64> {
    for (ptr, bytes) in [(rp, rb), (wp, wb), (ep, eb)] {
        let result = write_select_set(m, ptr, bytes)?;
        if result != 0 {
            return Ok(result);
        }
    }
    Ok(0)
}
fn pselect6_syscall(a: &Obj, m: &Obj, args: [u64; 6], explicit: bool) -> PyResult<i64> {
    let [nfds_raw, rp, wp, ep, timeout_ptr, sig_arg] = args;
    if nfds_raw > 16384 {
        return Ok(-22);
    }
    if sig_arg != 0 {
        return Err(Unsupported::new_err(
            "pselect6 with a temporary signal mask is not modeled",
        ));
    }
    let nfds = nfds_raw as u32;
    let len = ((nfds_raw as usize + 63) / 64) * 8;
    let rbits = match read_select_set(m, rp, len)? {
        Ok(value) => value,
        Err(code) => return Ok(code),
    };
    let wbits = match read_select_set(m, wp, len)? {
        Ok(value) => value,
        Err(code) => return Ok(code),
    };
    let ebits = match read_select_set(m, ep, len)? {
        Ok(value) => value,
        Err(code) => return Ok(code),
    };
    let timeout_ns: Option<u64> = if timeout_ptr != 0 {
        let duration = wait::timespec(m, timeout_ptr)?;
        if duration < 0 {
            return Ok(duration as i64);
        }
        if duration > u64::MAX as i128 {
            return Ok(-22);
        }
        Some(duration as u64)
    } else {
        None
    };
    let (count, out_r, out_w, out_e) = select_evaluate(a, nfds, &rbits, &wbits, &ebits)?;
    if count < 0 {
        return Ok(count);
    }
    if count > 0 || timeout_ns == Some(0) {
        let failed = write_select_outputs(m, rp, &out_r, wp, &out_w, ep, &out_e)?;
        if failed != 0 {
            return Ok(failed);
        }
        return Ok(count);
    }
    let failed = write_select_outputs(m, rp, &out_r, wp, &out_w, ep, &out_e)?;
    if failed != 0 {
        return Ok(failed);
    }
    let scheduler = a.getattr("scheduler")?;
    if scheduler.is_none() {
        return Err(Unsupported::new_err(
            "blocking select requires a native task scheduler",
        ));
    }
    let fds = a.getattr("fds")?;
    let mut host_backed = false;
    for fd in 0..nfds {
        if select_bits(&rbits, fd) || select_bits(&wbits, fd) || select_bits(&ebits, fd) {
            let row = fds.call_method1("get", (fd as u64,))?;
            if !row.is_none() && !row.call_method1("get", ("host",))?.is_none() {
                host_backed = true;
                break;
            }
        }
    }
    let py = m.py();
    let state = PyDict::new(py);
    state.set_item("nfds", nfds)?;
    state.set_item("rb", PyBytes::new(py, &rbits))?;
    state.set_item("wb", PyBytes::new(py, &wbits))?;
    state.set_item("eb", PyBytes::new(py, &ebits))?;
    state.set_item("rp", rp)?;
    state.set_item("wp", wp)?;
    state.set_item("ep", ep)?;
    let deadline = if host_backed {
        state.set_item("host_backed", true)?;
        state.set_item("timeout_ns", timeout_ns)?;
        state.set_item("timeout_result", 0)?;
        None
    } else if let Some(ns) = timeout_ns {
        Some(wait::now(&scheduler, 1)?.saturating_add(ns as u128))
    } else {
        None
    };
    wait::block(&scheduler, "select", &state, 1, deadline, explicit)?;
    Ok(0)
}

#[pyfunction]
pub fn retry_select_wait(s: &Obj, task: &Obj) -> PyResult<Option<i64>> {
    let wait = task.getattr("wait")?;
    if wait.is_none() || !wait.get_item("kind")?.eq("select")? {
        return Ok(None);
    }
    let a = s.getattr("android")?;
    let m = s.getattr("machine")?;
    let nfds: u32 = wait.get_item("nfds")?.extract()?;
    let rbits = wait.get_item("rb")?.extract::<Vec<u8>>()?;
    let wbits = wait.get_item("wb")?.extract::<Vec<u8>>()?;
    let ebits = wait.get_item("eb")?.extract::<Vec<u8>>()?;
    let rp: u64 = wait.get_item("rp")?.extract()?;
    let wp: u64 = wait.get_item("wp")?.extract()?;
    let ep: u64 = wait.get_item("ep")?.extract()?;
    let (count, out_r, out_w, out_e) = select_evaluate(&a, nfds, &rbits, &wbits, &ebits)?;
    if count < 0 {
        return Ok(Some(count));
    }
    if count == 0 {
        return Ok(None);
    }
    let failed = write_select_outputs(&m, rp, &out_r, wp, &out_w, ep, &out_e)?;
    if failed != 0 {
        return Ok(Some(failed));
    }
    Ok(Some(count))
}

pub fn poll_syscall(a: &Obj, m: &Obj, n: u64, args: [u64; 6], explicit: bool) -> PyResult<i64> {
    let [fd, x, y, z, mask, _] = args;
    let py = a.py();
    let fds = a.getattr("fds")?;
    let invalid = |file: &Obj| -> PyResult<bool> {
        Ok(file.is_none() || file.get_item("flags")?.extract::<u64>()? & 0x200000 != 0)
    };
    if n == 72 {
        return pselect6_syscall(a, m, args, explicit);
    }
    if n == 73 {
        return ppoll_syscall(a, m, fd, x, y, z, mask, explicit);
    }
    if n == 19 || n == 20 {
        let (name, flags, allowed) = if n == 19 {
            ("eventfd", x, CLOEXEC | NONBLOCK | 1)
        } else {
            ("eventpoll", fd, CLOEXEC)
        };
        if flags & !allowed != 0 {
            return Ok(-22);
        }
        let file = PyDict::new(py);
        file.set_item("content", PyBytes::new(py, b""))?;
        file.set_item("mode", 0o600)?;
        file.set_item(
            "mtime",
            a.getattr("now")?.extract::<u128>()? / 1_000_000_000,
        )?;
        let slot = a
            .call_method1(
                "_store_open_file",
                (format!("anon_inode:[{name}]"), file, 2 | (flags & NONBLOCK)),
            )?
            .extract::<i64>()?;
        fds.call_method1("set_flags", (slot, u8::from(flags & CLOEXEC != 0)))?;
        let entry = fds.get_item(slot)?;
        if n == 19 {
            entry.set_item("eventfd", fd as u32)?;
            entry.set_item("semaphore", flags & 1 != 0)?;
        } else {
            entry.set_item("epoll", Py::new(py, Poll::new())?)?;
            entry.set_item("creator_tid", a.getattr("_active_tid")?)?;
        }
        return Ok(slot);
    }
    let ep = fds.call_method1("get", (fd,))?;
    if n == 21 {
        let file = fds.call_method1("get", (y,))?;
        if ep.is_none() || invalid(&file)? {
            return Ok(-9);
        }
        if !ep.contains("epoll")? || file.is(&ep) || !(1..=3).contains(&x) {
            return Ok(-22);
        }
        if !file.contains("eventfd")?
            && !file.contains("pipe")?
            && !file.contains("host")?
            && !file.contains("dns_proxy")?
        {
            return Ok(-1);
        }
        let (bits, cookie) = if x == 2 {
            (0, 0)
        } else {
            if !contains(m, z, 16, 1)? {
                return Ok(-14);
            }
            let data = m.call_method1("read", (z, 16))?.extract::<[u8; 16]>()?;
            (
                u32::from_le_bytes(data[..4].try_into().unwrap()),
                u64::from_le_bytes(data[8..].try_into().unwrap()),
            )
        };
        let poll = ep.get_item("epoll")?;
        let result = poll.extract::<PyRefMut<'_, Poll>>()?.control(
            py,
            x,
            y,
            file.extract()?,
            bits,
            cookie,
        )?;
        return Ok(result as i64);
    }
    if !(1..=i32::MAX as u64 / 16).contains(&y) {
        return Ok(-22);
    }
    if invalid(&ep)? {
        return Ok(-9);
    }
    if !ep.contains("epoll")? {
        return Ok(-22);
    }
    if mask != 0 {
        return Err(Unsupported::new_err(
            "epoll_pwait with a temporary signal mask",
        ));
    }
    let result = ep
        .get_item("epoll")?
        .extract::<PyRefMut<'_, Poll>>()?
        .collect(m, x, y as usize)?;
    let timeout = z as i32;
    if result != 0 || timeout == 0 {
        return Ok(result as i64);
    }
    let s = a.getattr("scheduler")?;
    if s.is_none() {
        return Err(Unsupported::new_err(
            "blocking epoll wait requires a native task scheduler",
        ));
    }
    let host_backed = ep
        .get_item("epoll")?
        .extract::<PyRef<Poll>>()?
        .has_host(py)?;
    let deadline = if timeout > 0 && !host_backed {
        Some(wait::now(&s, 1)?.saturating_add(timeout as u128 * 1_000_000))
    } else {
        None
    };
    let state = PyDict::new(py);
    state.set_item("output", x)?;
    state.set_item("count", y)?;
    if host_backed {
        state.set_item("host_backed", true)?;
        state.set_item(
            "timeout_ns",
            if timeout > 0 {
                Some(timeout as u64 * 1_000_000)
            } else {
                None
            },
        )?;
        state.set_item("timeout_result", 0)?;
    }
    wait::block(&s, "epoll", &state, 1, deadline, explicit)?;
    s.getattr("current")?.setattr("poll_file", ep)?;
    Ok(0)
}
