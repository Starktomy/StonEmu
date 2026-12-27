//! Guest file I/O. Rust owns descriptor classification and open-description
//! offsets. Android device and Binder callbacks stay at the platform boundary.
use crate::syscall::{contains, ExecutionError, Unsupported};
use crate::{io::counter_io, vfs};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PySlice},
};
type Obj<'p> = Bound<'p, PyAny>;
const O_PATH: u64 = 0x200000;
const O_NONBLOCK: u64 = 0x800;
const MAX: u64 = 16 << 20;

fn fail(_a: &Obj, code: i64) -> PyResult<i64> {
    Ok(-code)
}
fn check(m: &Obj, ptr: u64, size: u64, prot: u32) -> PyResult<bool> {
    contains(m, ptr, size, prot)
}

pub fn read(a: &Obj, m: &Obj, fd: u64, ptr: u64, size: u64) -> PyResult<i64> {
    if size > MAX {
        return Err(ExecutionError::new_err("VFS read budget"));
    }
    let row = a.getattr("fds")?.call_method1("get", (fd,))?;
    if row.is_none() {
        return fail(a, 9);
    }
    let flags = row.call_method1("get", ("flags", 0))?.extract::<u64>()?;
    if flags & O_PATH != 0 {
        return fail(a, 9);
    }
    if row.contains("binder")? || row.contains("epoll")? {
        return fail(a, 22);
    }
    if row.call_method1("get", ("socket", false))?.is_truthy()? && !row.contains("pipe")? {
        return fail(a, 11);
    }
    if row.contains("eventfd")? {
        let result = counter_io(a, &row, ptr, size, false)?;
        return if result < 0 {
            fail(a, -result as i64)
        } else {
            Ok(result as i64)
        };
    }
    if row.contains("pipe")? {
        if !row.get_item("read")?.is_truthy()? {
            return fail(a, 9);
        }
        if !check(m, ptr, size, 2)? {
            return fail(a, 14);
        }
        let pipe = row.get_item("pipe")?;
        let data = pipe.call_method1("recv", (size,))?;
        if data.is_none() {
            if flags & O_NONBLOCK != 0 {
                return fail(a, 11);
            }
            return Err(Unsupported::new_err(
                "blocking pipe read would stall the single-thread harness",
            ));
        }
        let length = data.len()? as i64;
        if length > 0 {
            m.call_method1("write", (ptr, data))?;
        }
        return Ok(length);
    }
    if row.call_method1("get", ("directory", false))?.is_truthy()? || flags & 3 == 1 {
        return fail(a, 21);
    }
    if !check(m, ptr, size, 2)? {
        return fail(a, 14);
    }
    let file = row.get_item("file")?;
    if file.contains("ashmem")? {
        let area = file.get_item("ashmem")?;
        let data = area.get_item("data")?;
        if data.is_none() {
            return fail(a, 9);
        }
        let position = row.get_item("position")?.extract::<u64>()?;
        let total = area.get_item("size")?.extract::<u64>()?;
        let length = size.min(total.saturating_sub(position));
        if length > 0 {
            let slice = data.get_item(PySlice::new(
                m.py(),
                position as isize,
                (position + length) as isize,
                1,
            ))?;
            m.call_method1("write", (ptr, slice))?;
            row.set_item("position", position + length)?;
        }
        return Ok(length as i64);
    }
    let device = file.call_method1("get", ("device",))?;
    if !device.is_none() {
        let data = a
            .getattr("vfs")?
            .getattr("resolver")?
            .call_method1("read_device", (a, device, size))?;
        let length = data.len()? as i64;
        if length > 0 {
            m.call_method1("write", (ptr, data))?;
        }
        return Ok(length);
    }
    let position = row.get_item("position")?.extract::<u64>()?;
    let data = vfs::read_file(&file, position as usize, size as usize)?;
    let length = data.len()? as i64;
    if length > 0 {
        m.call_method1("write", (ptr, &data))?;
    }
    row.set_item("position", position + length as u64)?;
    row.set_item("eof", (length as u64) < size)?;
    Ok(length)
}

pub fn write(a: &Obj, m: &Obj, fd: u64, ptr: u64, size: u64) -> PyResult<i64> {
    if size > MAX {
        return Err(ExecutionError::new_err("VFS write budget"));
    }
    if !check(m, ptr, size, 1)? {
        return fail(a, 14);
    }
    if fd == 1 || fd == 2 {
        m.call_method1("read", (ptr, size))?;
        let event = PyDict::new(m.py());
        event.set_item("fd", fd)?;
        event.set_item("bytes", size)?;
        m.call_method("event", ("target-output",), Some(&event))?;
        return Ok(size as i64);
    }
    let row = a.getattr("fds")?.call_method1("get", (fd,))?;
    if row.is_none() {
        return fail(a, 9);
    }
    let flags = row.call_method1("get", ("flags", 0))?.extract::<u64>()?;
    if flags & O_PATH != 0 {
        return fail(a, 9);
    }
    if row.contains("binder")? || row.contains("epoll")? {
        return fail(a, 22);
    }
    if row.call_method1("get", ("socket", false))?.is_truthy()? && !row.contains("pipe")? {
        if !row.call_method1("get", ("logd", false))?.is_truthy()? {
            return fail(a, 89);
        }
        return a
            .getattr("logcat")?
            .call_method1("datagram", (m.call_method1("read", (ptr, size))?,))?
            .extract();
    }
    if row.contains("eventfd")? {
        let result = counter_io(a, &row, ptr, size, true)?;
        return if result < 0 {
            fail(a, -result as i64)
        } else {
            Ok(result as i64)
        };
    }
    if row.contains("pipe")? {
        if row.get_item("read")?.is_truthy()?
            && !row.call_method1("get", ("duplex", false))?.is_truthy()?
        {
            return fail(a, 9);
        }
        let candidate = row.call_method1("get", ("write_pipe",))?;
        let pipe = if candidate.is_none() {
            row.get_item("pipe")?
        } else {
            candidate
        };
        let bytes = m.call_method1("read", (ptr, size))?;
        let result = pipe.call_method1("send", (bytes,))?.extract::<i64>()?;
        if result == -11 && flags & O_NONBLOCK == 0 {
            return Err(Unsupported::new_err(
                "blocking pipe write would stall the single-thread harness",
            ));
        }
        return if result < 0 {
            fail(a, -result)
        } else {
            Ok(result)
        };
    }
    let file = row.get_item("file")?;
    if row.call_method1("get", ("directory", false))?.is_truthy()? {
        return fail(a, 21);
    }
    if file.call_method1("get", ("device",))?.is_truthy()? {
        let device = file.get_item("device")?.extract::<String>()?;
        if file.contains("ashmem")? {
            return fail(a, 22);
        }
        let channel = m
            .py()
            .import("stonemu.android.logcat")?
            .getattr("LOG_DEVICES")?
            .call_method1("get", (device,))?;
        if !channel.is_none() {
            return a
                .getattr("logcat")?
                .call_method1("append", (channel, m.call_method1("read", (ptr, size))?))?
                .extract();
        }
        return Ok(size as i64);
    }
    if flags & 3 == 0 {
        return fail(a, 9);
    }
    let bytes = m.call_method1("read", (ptr, size))?.extract::<Vec<u8>>()?;
    let result = vfs::write_file(&a.getattr("vfs")?, &row, &PyBytes::new(m.py(), &bytes))?;
    if result == -27 {
        return Err(ExecutionError::new_err("VFS file budget"));
    }
    Ok(result)
}

pub fn duplicate(
    a: &Obj,
    _m: &Obj,
    fd: u64,
    low: u64,
    fixed: bool,
    cloexec: bool,
) -> PyResult<i64> {
    let table = a.getattr("fds")?;
    if !table.contains(fd)? {
        return Ok(-9);
    }
    if fixed && fd != low && low < (1 << 20) && table.contains(low)? {
        let result = a.call_method1("_close", (low,))?.extract::<i64>()?;
        if result != 0 {
            return Ok(result);
        }
    }
    let result = table
        .call_method1("duplicate", (fd, low, fixed, cloexec))?
        .extract::<i64>()?;
    if result < 0 {
        return Ok(result);
    }
    let next = table.call_method1("vacant", (a.getattr("next_fd")?, 1 << 20))?;
    a.setattr("next_fd", next)?;
    let fields = PyDict::new(a.py());
    fields.set_item("oldfd", fd)?;
    fields.set_item("newfd", result)?;
    fields.set_item("cloexec", cloexec)?;
    a.getattr("m")?.call_method(
        "substitute",
        (if fixed { "fd-dup3" } else { "fd-dup" },),
        Some(&fields),
    )?;
    Ok(result)
}
