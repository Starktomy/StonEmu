//! Guest file tables and poll sources. A record is shared across dup and Binder.
//! Descriptor flags belong to the slot. The backing object survives slot reuse.
use pyo3::{
    exceptions::{PyKeyError, PyValueError},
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
const MAX: u64 = u64::MAX - 1;

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<FileTable>()?;
    m.add_class::<Pipe>()?;
    m.add_class::<Poll>()?;
    m.add_function(wrap_pyfunction!(counter, m)?)?;
    Ok(())
}

#[derive(Default)]
#[pyclass(mapping, module = "stonemu.kernel._kernel")]
struct FileTable {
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
    fn vacant(&self, low: u64, limit: u64) -> u64 {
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
struct Pipe {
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
    fn new(packet: bool) -> Self {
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

#[pyfunction]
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

fn readiness(file: &Bound<'_, PyDict>) -> PyResult<u32> {
    if let Some(value) = file.get_item("eventfd")? {
        let value = value.extract::<u64>()?;
        return Ok((if value > 0 { READ } else { 0 }) | (if value < MAX { WRITE } else { 0 }));
    }
    let pipe = file.as_any().get_item("pipe")?;
    let mut bits = pipe
        .extract::<PyRef<'_, Pipe>>()?
        .readiness(file.as_any().get_item("read")?.is_truthy()?);
    if let Some(outgoing) = file.get_item("write_pipe")? {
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
            return Err(PyValueError::new_err(format!(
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
            let bits = readiness(w.file.bind(m.py()))? & (w.events | ERR | HUP);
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
