//! Android common 5.15 ashmem ioctls. A backing may be referenced by multiple
//! Binder processes. Count each allocation once when enforcing the budget.
use crate::{
    memory::{up, Pages, PAGE},
    syscall::{contains, ExecutionError},
};
use pyo3::{
    exceptions::PyMemoryError,
    prelude::*,
    types::{PyBytes, PyDict, PySlice},
};
use std::collections::BTreeSet;
type Obj<'p> = Bound<'p, PyAny>;
const LIMIT: u64 = 64 << 20;
pub fn ioctl(m: &Obj, area: &Obj, request: u32, arg: u64) -> PyResult<i64> {
    let data = area.get_item("data")?;
    match request {
        0x41007701 => {
            if !data.is_none() {
                return Ok(-22);
            }
            let name = match m.call_method1("strn", (arg, 256)) {
                Err(e) if e.is_instance_of::<ExecutionError>(m.py()) => return Ok(-14),
                v => v?,
            };
            let name = name.extract::<Vec<u8>>()?;
            area.set_item("name", PyBytes::new(m.py(), &name[..name.len().min(255)]))?;
        }
        0x81007702 => {
            let mut name = area.get_item("name")?.extract::<Vec<u8>>()?;
            if name.is_empty() {
                name.extend(b"dev/ashmem");
            }
            name.push(0);
            if !contains(m, arg, name.len() as u64, 2)? {
                return Ok(-14);
            }
            m.call_method1("write", (arg, PyBytes::new(m.py(), &name)))?;
        }
        0x40087703 => {
            if !data.is_none() || arg > LIMIT {
                return Ok(-22);
            }
            area.set_item("size", arg)?;
        }
        0x7704 => return area.get_item("size")?.extract(),
        0x40087705 => {
            if arg & !area.get_item("mask")?.extract::<u64>()? != 0 {
                return Ok(-22);
            }
            area.set_item("mask", arg)?;
        }
        0x7706 => return area.get_item("mask")?.extract(),
        0x40087707 | 0x40087708 | 0x7709 => {
            if data.is_none() {
                return Ok(-22);
            }
            if !contains(m, arg, 8, 1)? {
                return Ok(-14);
            }
            let pair = m.call_method1("rq", (arg,))?.extract::<u64>()?;
            let offset = pair & 0xffffffff;
            let length = pair >> 32;
            let total = data.len()? as u64;
            let end = if length == 0 { total } else { offset + length };
            if offset % PAGE != 0 || end % PAGE != 0 || end > total || end <= offset {
                return Ok(-22);
            }
            let mut pages: BTreeSet<u64> = area
                .get_item("unpinned")?
                .extract::<Vec<u64>>()?
                .into_iter()
                .collect();
            let range = (offset / PAGE)..(end / PAGE);
            match request {
                0x7709 => return Ok(i64::from(pages.range(range).next().is_none())),
                0x40087708 => pages.extend(range),
                _ => pages.retain(|i| !range.contains(i)),
            }
            area.set_item("unpinned", pages.into_iter().collect::<Vec<_>>())?;
        }
        _ => return Ok(-25),
    }
    Ok(0)
}
fn fits(a: &Obj, m: &Obj, total: u64, limit: u64) -> PyResult<bool> {
    let mut seen = BTreeSet::new();
    let mut budget = total;
    let mut count = |buf: Obj| -> PyResult<()> {
        if !buf.is_none() && seen.insert(buf.as_ptr() as usize) {
            budget += buf.len()? as u64;
        }
        Ok(())
    };
    for view in m.getattr("shared_views")?.try_iter()? {
        count(view?.get_item(2)?)?;
    }
    for row in a.getattr("fds")?.call_method0("values")?.try_iter()? {
        let row = row?;
        if row.contains("file")? {
            let file = row.get_item("file")?;
            if file.contains("ashmem")? {
                count(file.get_item("ashmem")?.get_item("data")?)?;
            }
        }
    }
    Ok(budget <= limit)
}

pub fn map(
    a: &Obj,
    m: &Obj,
    area: &Obj,
    len: u64,
    prot: u64,
    flags: u64,
    offset: u64,
) -> PyResult<i64> {
    let py = m.py();
    let size = up(len).unwrap();
    let total = up(area.get_item("size")?.extract()?).unwrap_or(0);
    let mask = area.get_item("mask")?.extract::<u64>()?;
    let shared = flags == 1;
    if total == 0 || offset.checked_add(size).is_none_or(|v| v > total) || !matches!(flags, 1 | 2) {
        return Ok(-22);
    }
    if prot & !mask != 0 {
        return Ok(-13);
    }
    if shared && !m.getattr("backend")?.hasattr("mem_map_shared")? {
        return Ok(-95);
    }
    let limit = m.getattr("max_memory")?.extract::<u64>()?;
    let mut mapped = size;
    for region in m.getattr("regions")?.try_iter()? {
        mapped += region?.getattr("size")?.extract::<u64>()?;
    }
    if mapped > limit {
        return Ok(-12);
    }
    let mut data = area.get_item("data")?;
    let fresh = data.is_none();
    if fresh {
        if !fits(a, m, total, limit)? {
            return Ok(-12);
        }
        data = match Pages::new(py, total as usize) {
            Err(e) if e.is_instance_of::<PyMemoryError>(py) => return Ok(-12),
            value => Py::new(py, value?)?.into_bound(py).into_any(),
        };
    }
    let name = area.get_item("name")?.extract::<Vec<u8>>()?;
    let map_pages = || -> PyResult<u64> {
        let hint = m
            .call_method1("find_mmap_space", (size,))?
            .extract::<u64>()?;
        let label = format!("ashmem:{}@{hint:x}", String::from_utf8_lossy(&name));
        let kw = PyDict::new(py);
        kw.set_item("backing", "ashmem")?;
        kw.set_item("max_prot", mask)?;
        kw.set_item("offset", offset)?;
        if shared {
            kw.set_item("shared", &data)?;
        }
        m.call_method("mmap_new", (size, prot, label), Some(&kw))?
            .extract()
    };
    let addr = match map_pages() {
        Err(e)
            if e.is_instance_of::<ExecutionError>(py) || e.is_instance_of::<PyMemoryError>(py) =>
        {
            return Ok(-12)
        }
        v => v?,
    };
    if fresh {
        area.set_item("data", &data)?;
    }
    let vma = m.call_method1("_reservation", (addr, size))?;
    vma.set_item("store", area)?;
    vma.set_item("offset", offset)?;
    vma.set_item("shared", shared)?;
    if !shared && !fresh {
        let kw = PyDict::new(py);
        kw.set_item("force", true)?;
        for pos in (0..size).step_by(1 << 20) {
            let start = offset + pos;
            let stop = start + (size - pos).min(1 << 20);
            let bytes = data.get_item(PySlice::new(py, start as isize, stop as isize, 1))?;
            m.call_method("write", (addr + pos, bytes), Some(&kw))?;
        }
    }
    let fields = PyDict::new(py);
    fields.set_item("address", format!("{addr:#x}"))?;
    fields.set_item("length", len)?;
    fields.set_item("shared", shared)?;
    m.call_method("substitute", ("ashmem-map",), Some(&fields))?;
    Ok(addr as i64)
}
