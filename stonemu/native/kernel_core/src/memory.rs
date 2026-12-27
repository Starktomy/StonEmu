//! ARM64 VMA ownership and remap decisions. The backend commits or rolls back
//! Unicorn mappings only after validation completes.
use pyo3::{
    exceptions::{PyMemoryError, PyValueError},
    prelude::*,
    types::{PyByteArray, PyDict, PySlice},
};
use std::collections::BTreeMap;

const PAGE: u64 = 4096;
fn up(n: u64) -> Option<u64> {
    n.checked_add(PAGE - 1).map(|v| v & !(PAGE - 1))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Pages>()?;
    m.add_class::<Reservations>()?;
    m.add_function(wrap_pyfunction!(remap, m)?)?;
    Ok(())
}

// The allocation never resizes. Only Unicorn and the owning interpreter
// access bytes. No Rust slice into live guest memory escapes a call.
#[pyclass(module = "stonemu.kernel._kernel")]
struct Pages {
    storage: Py<PyByteArray>,
}

#[pymethods]
impl Pages {
    #[new]
    fn new(py: Python<'_>, size: usize) -> PyResult<Self> {
        if size > 512 << 20 {
            return Err(PyMemoryError::new_err("page allocation limit"));
        }
        let storage = PyByteArray::new_with(py, size, |_| Ok(()))?;
        Ok(Self {
            storage: storage.unbind(),
        })
    }
    fn __len__(&self, py: Python<'_>) -> usize {
        self.storage.bind(py).len()
    }
    fn pointer(&self, py: Python<'_>, offset: usize, len: usize) -> PyResult<usize> {
        let bytes = self.storage.bind(py);
        if len == 0 || offset.checked_add(len).is_none_or(|end| end > bytes.len()) {
            return Err(PyValueError::new_err("mapping outside backing"));
        }
        Ok(bytes.data() as usize + offset)
    }
    fn __getitem__<'p>(
        &self,
        py: Python<'p>,
        key: &Bound<'p, PySlice>,
    ) -> PyResult<Bound<'p, PyAny>> {
        self.storage.bind(py).get_item(key)
    }
    fn __setitem__(
        &self,
        py: Python<'_>,
        key: &Bound<'_, PySlice>,
        value: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let data = self.storage.bind(py);
        let slice = key.indices(data.len() as isize)?;
        let bytes = py.import("builtins")?.getattr("bytes")?.call1((value,))?;
        if slice.step != 1 || slice.slicelength != bytes.len()? {
            return Err(PyValueError::new_err("cannot resize pinned guest memory"));
        }
        // Use normalized indices even if the caller supplied a custom __index__.
        data.set_item(PySlice::new(py, slice.start, slice.stop, 1), bytes)
    }
    fn __deepcopy__(&self, py: Python<'_>, _memo: &Bound<'_, PyAny>) -> PyResult<Self> {
        Ok(Self {
            storage: self.storage.bind(py).call_method0("copy")?.extract()?,
        })
    }
}

#[derive(Default)]
#[pyclass(module = "stonemu.kernel._kernel")]
struct Reservations {
    tree: BTreeMap<u64, Py<PyDict>>,
}
impl Reservations {
    fn find<'a>(
        &'a self,
        py: Python<'a>,
        base: u64,
        size: u64,
    ) -> PyResult<Option<&'a Bound<'a, PyDict>>> {
        let Some((&start, row)) = self.tree.range(..=base).next_back() else {
            return Ok(None);
        };
        let len: u64 = row.bind(py).as_any().get_item("size")?.extract()?;
        Ok((base - start <= len.saturating_sub(size) && size <= len).then(|| row.bind(py)))
    }
}
#[pymethods]
impl Reservations {
    #[new]
    fn new() -> Self {
        Self::default()
    }
    fn __len__(&self) -> usize {
        self.tree.len()
    }
    fn __iter__<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        self.tree
            .values()
            .collect::<Vec<_>>()
            .into_pyobject(py)?
            .call_method0("__iter__")
    }
    fn __eq__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<bool> {
        self.tree
            .values()
            .collect::<Vec<_>>()
            .into_pyobject(py)?
            .eq(other)
    }
    fn append(&mut self, py: Python<'_>, row: Py<PyDict>) -> PyResult<()> {
        let base = row.bind(py).as_any().get_item("address")?.extract()?;
        if self.tree.contains_key(&base) {
            return Err(PyValueError::new_err("duplicate VMA"));
        }
        self.tree.insert(base, row);
        Ok(())
    }
    fn lookup(&self, py: Python<'_>, base: u64, size: u64) -> PyResult<Option<Py<PyDict>>> {
        Ok(self.find(py, base, size)?.map(|r| r.clone().unbind()))
    }
    fn release(&mut self, py: Python<'_>, base: u64, size: u64) -> PyResult<bool> {
        let Some(row) = self.find(py, base, size)? else {
            return Ok(false);
        };
        let start: u64 = row.as_any().get_item("address")?.extract()?;
        let stop = start + row.as_any().get_item("size")?.extract::<u64>()?;
        let end = base + size;
        let mut residuals = Vec::new();
        if start < base {
            let left = row.copy()?;
            left.set_item("size", base - start)?;
            residuals.push((start, left.unbind()));
        }
        if end < stop {
            let right = row.copy()?;
            right.set_item("address", end)?;
            right.set_item("size", stop - end)?;
            if let Some(v) = row.get_item("offset")? {
                right.set_item("offset", v.extract::<u64>()? + (end - start))?;
            }
            residuals.push((end, right.unbind()));
        }
        self.tree.remove(&start);
        self.tree.extend(residuals);
        Ok(true)
    }
    fn free(&self, py: Python<'_>, address: u64, size: u64) -> PyResult<bool> {
        let Some(end) = address.checked_add(size) else {
            return Ok(false);
        };
        let Some((&start, row)) = self.tree.range(..end).next_back() else {
            return Ok(true);
        };
        Ok(start + row.bind(py).as_any().get_item("size")?.extract::<u64>()? <= address)
    }
    fn __deepcopy__(&self, py: Python<'_>, memo: &Bound<'_, PyDict>) -> PyResult<Self> {
        let copy = py.import("copy")?.getattr("deepcopy")?;
        let mut out = Self::new();
        for (&start, row) in &self.tree {
            out.tree.insert(start, copy.call1((row, memo))?.extract()?);
        }
        Ok(out)
    }
}

#[pyfunction]
fn remap(
    android: &Bound<'_, PyAny>,
    adapter: &Bound<'_, PyAny>,
    address: u64,
    old_length: u64,
    new_length: u64,
    flags: u64,
    target: u64,
) -> PyResult<i64> {
    let m = android.getattr("m")?;
    let fixed = flags & 2 != 0;
    let keep = flags & 4 != 0;
    let mov = flags & 1 != 0;
    let (Some(old), Some(new)) = (up(old_length), up(new_length)) else {
        return Ok(-22);
    };
    if flags & !7 != 0
        || ((fixed || keep) && !mov)
        || (keep && old_length != new_length)
        || address % PAGE != 0
        || new == 0
    {
        return Ok(-22);
    }
    if fixed
        && (target % PAGE != 0
            || target.checked_add(new).is_none_or(|end| {
                end > 1 << 56 || address < end && target < address.saturating_add(old.max(PAGE))
            }))
    {
        return Ok(-22);
    }
    if new > 1 << 40 {
        return Ok(-12);
    }
    let area = m.call_method1("_reservation", (address, old.max(1)))?;
    if area.is_none() {
        return Ok(-14);
    }
    if old == 0 && (!mov || !area.call_method1("get", ("shared",))?.is_truthy()?) {
        return Ok(-22);
    }
    if new <= old && !fixed && !keep {
        if new < old {
            let error = adapter
                .call_method1("munmap", (android, address + new, old - new))?
                .extract::<i64>()?;
            if error != 0 {
                return Ok(error);
            }
        }
        return Ok(address as i64);
    }
    let checked = old.max(PAGE).min(new);
    let mut covered = 0;
    let mut permissions = None;
    for span in m
        .call_method1("mapped_spans", (address, checked))?
        .try_iter()?
    {
        let span = span?;
        let bits = span.getattr("permissions")?.extract::<u32>()?;
        if permissions.is_some_and(|p| p != bits) {
            return Ok(-14);
        }
        permissions = Some(bits);
        covered += span.getattr("size")?.extract::<u64>()?;
    }
    let prot = permissions.unwrap_or(0);
    if covered < checked && prot != 0 {
        return Ok(-14);
    }
    let start = area.get_item("address")?.extract::<u64>()?;
    let stop = start + area.get_item("size")?.extract::<u64>()?;
    let store = area.call_method1("get", ("store",))?;
    if !store.is_none() {
        let field = if area.get_item("backing")?.eq("vfs")? {
            "content"
        } else {
            "data"
        };
        let len = store.get_item(field)?.len()? as u64;
        let offset = area.get_item("offset")?.extract::<u64>()? + (address - start);
        if offset + new > up(len).unwrap_or(0) {
            return Ok(-95);
        }
    }
    let target = if fixed {
        let dest = m.call_method1("_reservation", (target, new))?;
        if dest.is_none() && !m.call_method1("_range_free", (target, new))?.is_truthy()? {
            return Ok(-12);
        }
        target
    } else if old > 0
        && !keep
        && address + old == stop
        && m.call_method1("_can_extend", (stop, new - old))?
            .is_truthy()?
    {
        address
    } else if mov {
        m.call_method1("find_mmap_space", (new,))?.extract()?
    } else {
        return Ok(-12);
    };
    adapter
        .call_method1(
            "_commit_remap",
            (android, area, address, old, target, new, prot, fixed, keep),
        )?
        .extract()
}
