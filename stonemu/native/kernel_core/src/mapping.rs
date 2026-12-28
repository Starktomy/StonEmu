//! arm64 mmap family. Rust validates complete ranges before asking the Unicorn
//! adapter to bind, split, populate or restore guest pages.
use crate::{
    memory::{remap, up, PAGE},
    syscall::{contains, ExecutionError, Unsupported},
};
use pyo3::{
    exceptions::PyMemoryError,
    prelude::*,
    types::{PyBytes, PyDict},
};

type Obj<'p> = Bound<'p, PyAny>;
const MAX_LENGTH: u64 = 1 << 40;
const ADDRESS_MASK: u64 = (1 << 56) - 1;
fn allocation(py: Python<'_>, result: PyResult<i64>) -> PyResult<i64> {
    match result {
        Err(e)
            if e.is_instance_of::<ExecutionError>(py) || e.is_instance_of::<PyMemoryError>(py) =>
        {
            Ok(-12)
        }
        value => value,
    }
}

pub fn dispatch(
    a: &Obj,
    m: &Obj,
    n: u64,
    [raw, len, arg, flags, fd, offset]: [u64; 6],
) -> PyResult<i64> {
    let addr = raw & ADDRESS_MASK;
    let py = m.py();
    match n {
        215 => unmap(a, m, addr, len),
        216 => {
            // Only untag the old range. A tagged fixed destination must fail.
            let adapter = py.import("stonemu.android.memory")?;
            let result = allocation(py, remap(a, adapter.as_any(), addr, len, arg, flags, fd))?;
            let event = PyDict::new(py);
            for (field, v) in [
                ("address", raw),
                ("old_length", len),
                ("new_length", arg),
                ("flags", flags),
                ("target", fd),
            ] {
                event.set_item(field, format!("{v:#x}"))?;
            }
            event.set_item(
                "result",
                if result < 0 {
                    format!("-{:#x}", result.unsigned_abs())
                } else {
                    format!("{result:#x}")
                },
            )?;
            m.call_method("substitute", ("mremap",), Some(&event))?;
            Ok(result)
        }
        222 => map(a, m, [addr, len, arg, flags, fd, offset]),
        226 => protect(a, m, addr, len, arg),
        227 => sync(a, m, addr, len, arg),
        232 => mincore(a, m, addr, len, arg),
        233 => advise(m, addr, len, arg as u32),
        _ => unreachable!(),
    }
}

fn mincore(a: &Obj, m: &Obj, addr: u64, len: u64, vec: u64) -> PyResult<i64> {
    if !addr.is_multiple_of(PAGE) {
        return Ok(-22);
    }
    if len == 0 {
        return Ok(0);
    }
    let Some(size) = up(len) else {
        return Ok(-12);
    };
    let pages = size / PAGE;
    let limit = m.getattr("max_memory")?.extract::<u64>()? / PAGE;
    if pages == 0 || pages > limit {
        return Ok(-12);
    }
    if vec.checked_add(pages).is_none() || !contains(m, vec, pages, 2)? {
        return Ok(-14);
    }
    let mut bits = vec![0u8; pages as usize];
    for index in 0..pages {
        let page = addr.saturating_add(index.saturating_mul(PAGE));
        if page >= addr && contains(m, page, PAGE, 0)? {
            bits[index as usize] = 1;
        } else {
            return Ok(-12);
        }
    }
    m.call_method1("write", (vec, PyBytes::new(a.py(), &bits)))?;
    Ok(0)
}

fn sync_file(a: &Obj, addr: u64, end: u64) -> PyResult<()> {
    let kw = PyDict::new(a.py());
    kw.set_item("start", addr)?;
    kw.set_item("end", end)?;
    a.call_method("_sync_file_mmaps", (), Some(&kw))?;
    Ok(())
}
fn views(a: &Obj, addr: u64, end: u64, prot: Option<u64>) -> PyResult<()> {
    if a.getattr("file_mmaps")?.is_truthy()? {
        a.py()
            .import("stonemu.android.memory")?
            .call_method1("_change_file_views", (a, addr, end, prot))?;
    }
    Ok(())
}
fn bounds(row: &Obj) -> PyResult<(u64, u64)> {
    let base = row.get_item("address")?.extract::<u64>()?;
    Ok((base, base + row.get_item("size")?.extract::<u64>()?))
}
pub fn unmap(a: &Obj, m: &Obj, addr: u64, len: u64) -> PyResult<i64> {
    let Some(size) = up(len) else { return Ok(-22) };
    let Some(end) = addr.checked_add(size) else {
        return Ok(-22);
    };
    if !addr.is_multiple_of(PAGE)
        || size == 0
        || addr < m.getattr("mmap_min")?.extract::<u64>()?
        || end > m.getattr("mmap_limit")?.extract::<u64>()?
    {
        return Ok(-22);
    }
    let mut spans = vec![];
    if m.call_method1("_reservation", (addr, size))?.is_none() {
        // Holes are permitted, loaded ELF segments and harness pages are not.
        for r in m.call_method1("mapped_spans", (addr, size))?.try_iter()? {
            let r = r?;
            if m.call_method1("_reservation", (r.getattr("address")?, r.getattr("size")?))?
                .is_none()
            {
                return Ok(-22);
            }
        }
        for r in m.getattr("reservations")?.try_iter()? {
            let (base, stop) = bounds(&r?)?;
            if base < end && addr < stop {
                spans.push((addr.max(base), end.min(stop)));
            }
        }
    } else {
        spans.push((addr, end));
    }
    sync_file(a, addr, end)?;
    for (start, stop) in spans {
        m.call_method1("unmap", (start, stop - start))?;
    }
    views(a, addr, end, None)?;
    Ok(0)
}

fn protect(a: &Obj, m: &Obj, addr: u64, len: u64, prot: u64) -> PyResult<i64> {
    if !addr.is_multiple_of(PAGE) || prot & !7 != 0 {
        return Ok(-22);
    }
    if len == 0 {
        return Ok(0);
    }
    let Some(size) = up(len) else { return Ok(-12) };
    let Some(end) = addr.checked_add(size) else {
        return Ok(-12);
    };
    let denied = |row: &Obj| -> PyResult<bool> {
        Ok(prot & !row.call_method1("get", ("max_prot", 7))?.extract::<u64>()? != 0)
    };
    let area = m.call_method1("_reservation", (addr, size))?;
    if !area.is_none() {
        if denied(&area)? {
            return Ok(-13);
        }
    } else {
        for row in m.getattr("reservations")?.try_iter()? {
            let row = row?;
            let (base, stop) = bounds(&row)?;
            if base < end && addr < stop && denied(&row)? {
                return Ok(-13);
            }
        }
    }
    if let Err(e) = m.call_method1("protect", (addr, size, prot)) {
        return allocation(a.py(), Err(e));
    }
    views(a, addr, end, Some(prot))?;
    Ok(0)
}
fn sync(a: &Obj, m: &Obj, mut addr: u64, len: u64, flags: u64) -> PyResult<i64> {
    if !addr.is_multiple_of(PAGE) || flags & !7 != 0 || flags & 5 == 5 {
        return Ok(-22);
    }
    let Some(end) = up(len).and_then(|n| addr.checked_add(n)) else {
        return Ok(-12);
    };
    if flags & 4 != 0 {
        sync_file(a, addr, end)?;
    }
    while addr < end {
        let area = m.call_method1("_reservation", (addr, 1))?;
        if area.is_none() {
            return Ok(-12);
        }
        addr = bounds(&area)?.1;
    }
    Ok(0)
}

fn advise(m: &Obj, addr: u64, len: u64, advice: u32) -> PyResult<i64> {
    if !matches!(advice,0..=4|8..=23|100|101) || !addr.is_multiple_of(PAGE) || len > MAX_LENGTH {
        return Ok(-22);
    }
    if len == 0 {
        return Ok(0);
    }
    let size = up(len).unwrap();
    let mut area = m.call_method1("_reservation", (addr, size))?;
    if area.is_none() {
        return Ok(-12);
    }
    let anon = area.get_item("backing")?.eq("anonymous")?;
    let event = PyDict::new(m.py());
    let name = match advice {
        4 | 8 if !anon => return Ok(-95),
        4 => {
            m.call_method1("discard_pages", (addr, size))?;
            "madvise-dontneed"
        }
        8 => "madvise-free-retained",
        0..=3 => {
            event.set_item("advice", advice)?;
            "madvise-hint"
        }
        18 | 19 => {
            let wipe = advice == 18;
            if wipe && !anon {
                return Ok(-22);
            }
            if wipe
                != area
                    .call_method1("get", ("wipe_on_fork", false))?
                    .is_truthy()?
            {
                let (base, stop) = bounds(&area)?;
                if addr != base || size != stop - base {
                    area = area.call_method0("copy")?;
                    if area.contains("offset")? {
                        area.set_item(
                            "offset",
                            area.get_item("offset")?.extract::<u64>()? + (addr - base),
                        )?;
                    }
                    area.set_item("address", addr)?;
                    area.set_item("size", size)?;
                    m.call_method1("_release_reservation", (addr, size))?;
                    m.getattr("reservations")?
                        .call_method1("append", (&area,))?;
                }
                area.set_item("wipe_on_fork", wipe)?;
            }
            event.set_item("enabled", wipe)?;
            "madvise-wipe-on-fork"
        }
        _ => {
            return Err(Unsupported::new_err(format!(
                "madvise advice {advice} not modeled"
            )))
        }
    };
    event.set_item("address", format!("{addr:#x}"))?;
    event.set_item("length", format!("{size:#x}"))?;
    m.call_method("substitute", (name,), Some(&event))?;
    Ok(0)
}

fn map(a: &Obj, m: &Obj, [addr, len, prot, flags, fd, offset]: [u64; 6]) -> PyResult<i64> {
    let py = m.py();
    let fixed = flags & 0x10 != 0;
    if len == 0
        || len > MAX_LENGTH
        || prot & !7 != 0
        || offset % PAGE != 0
        || fixed && (addr == 0 || !addr.is_multiple_of(PAGE))
    {
        return Ok(-22);
    }
    let size = up(len).unwrap();
    if flags & 0x20 != 0 {
        if offset != 0 {
            return Ok(-22);
        }
        if flags & !0x4032 != 0 || flags & 2 == 0 {
            return Err(Unsupported::new_err(format!(
                "anonymous mmap flags {flags:#x} not modeled"
            )));
        }
        let result = if fixed {
            if m.call_method1("_reservation", (addr, size))?.is_none() {
                return Err(Unsupported::new_err(format!(
                    "MAP_FIXED outside a modeled reservation: {addr:#x}+{size:#x}"
                )));
            }
            sync_file(a, addr, addr + size)?;
            m.call_method1("mmap_fixed", (addr, size, prot))
        } else {
            let kw = PyDict::new(py);
            kw.set_item("hint", addr)?;
            m.call_method("mmap_anonymous", (size, prot), Some(&kw))
        };
        let base = allocation(py, result.and_then(|v| v.extract()))?;
        if base < 0 {
            return Ok(base);
        }
        if fixed {
            views(a, addr, addr + size, None)?;
        }
        let event = PyDict::new(py);
        event.set_item("address", format!("{base:#x}"))?;
        event.set_item("length", format!("{size:#x}"))?;
        event.set_item("prot", prot)?;
        event.set_item("flags", format!("{flags:#x}"))?;
        event.set_item("committed", prot != 0)?;
        let name = if fixed {
            "mmap-fixed-anonymous"
        } else {
            "mmap-anonymous"
        };
        m.call_method("substitute", (name,), Some(&event))?;
        return Ok(base);
    }
    let row = a.getattr("fds")?.call_method1("get", (fd,))?;
    if row.is_none()
        || row.call_method1("get", ("directory",))?.is_truthy()?
        || row.call_method1("get", ("socket",))?.is_truthy()?
        || !row.contains("file")?
    {
        return Ok(-9);
    }
    let status = row.call_method1("get", ("flags", 0))?.extract::<u64>()?;
    if status & 0x200000 != 0 {
        return Ok(-9);
    }
    let file = row.get_item("file")?;
    if row.contains("binder")? {
        return crate::binder::map(&row.get_item("binder")?, m, addr, size, prot, flags, offset);
    }
    if file.contains("ashmem")? {
        return crate::ashmem::map(a, m, &file.get_item("ashmem")?, len, prot, flags, offset);
    }
    if flags & !0x13 != 0 {
        return Err(Unsupported::new_err(format!(
            "VFS mmap flags {flags:#x} not modeled"
        )));
    }
    if !matches!(flags & 3, 1 | 2) {
        return Ok(-22);
    }
    let shared = flags & 3 == 1;
    let may_write =
        !shared || status & 3 == 2 && !file.call_method1("get", ("readonly",))?.is_truthy()?;
    if status & 3 == 1 || prot & 2 != 0 && !may_write {
        return Ok(-13);
    }
    let total = up(file.get_item("content")?.len()? as u64).unwrap();
    if offset.checked_add(size).is_none_or(|end| end > total) {
        return Ok(-22);
    }
    if size > 512 << 20 || fixed && m.call_method1("_reservation", (addr, size))?.is_none() {
        return Ok(-12);
    }
    if shared && !m.getattr("backend")?.hasattr("mem_map_shared")? {
        return Ok(-95);
    }
    py.import("stonemu.android.memory")?
        .call_method1(
            "_commit_file_map",
            (a, addr, len, prot, flags, fd, offset, &row, may_write),
        )?
        .extract()
}
