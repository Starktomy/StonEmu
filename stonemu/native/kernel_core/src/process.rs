//! ARM64 process control and data transfer. Entropy replay and log sinks
//! belong to the Android environment supplied by the host.
use crate::syscall::{contains, ExecutionError, Unsupported};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict},
};
pyo3::import_exception!(stonemu.errors, ArtifactError);
type Obj<'p> = Bound<'p, PyAny>;

pub fn random(a: &Obj, m: &Obj, ptr: u64, size: u64, flags: u64) -> PyResult<i64> {
    if flags & !1 != 0 {
        return Ok(-22);
    }
    if size > 16 << 20 {
        return Err(ExecutionError::new_err("getrandom size budget"));
    }
    if !contains(m, ptr, size, 2)? {
        return Ok(-14);
    }
    let mut data = a.call_method1("_entropy_buffer", ("getrandom", m, size))?;
    if data.is_none() {
        data = a.getattr("rng")?.call_method1("randbytes", (size,))?;
    }
    m.call_method1("write", (ptr, data))?;
    Ok(size as i64)
}
pub fn uname(a: &Obj, m: &Obj, ptr: u64) -> PyResult<i64> {
    if !contains(m, ptr, 390, 2)? {
        return Ok(-14);
    }
    let release = a
        .getattr("env")?
        .call_method1("get", ("kernel_release", "5.15.0"))?
        .extract::<String>()
        .ok()
        .filter(|v| v.len() <= 64 && !v.contains('\0'))
        .ok_or_else(|| ArtifactError::new_err("invalid guest kernel release"))?;
    let mut data = [0u8; 390];
    for (buf, field) in data.as_chunks_mut::<65>().0.iter_mut().zip([
        "Linux",
        "localhost",
        &release,
        "#1 SMP PREEMPT",
        "aarch64",
        "(none)",
    ]) {
        buf[..field.len()].copy_from_slice(field.as_bytes());
    }
    m.call_method1("write", (ptr, PyBytes::new(m.py(), &data)))?;
    Ok(0)
}
fn string(m: &Obj, ptr: u64, limit: usize) -> PyResult<Vec<u8>> {
    m.call_method1("strn", (ptr, limit))?.extract()
}
pub fn prctl(a: &Obj, m: &Obj, [cmd, ptr, addr, len, name, _]: [u64; 6]) -> PyResult<i64> {
    let event = PyDict::new(m.py());
    let option = cmd as u32;
    match option {
        15 => {
            let mut bytes = string(m, ptr, 16)?;
            bytes.truncate(15);
            a.setattr("thread_name", PyBytes::new(m.py(), &bytes))?;
            event.set_item("option", "PR_SET_NAME")?;
            event.set_item("name", String::from_utf8_lossy(&bytes))?;
        }
        16 => {
            if !contains(m, ptr, 16, 2)? {
                return Ok(-14);
            }
            let mut bytes = a.getattr("thread_name")?.extract::<Vec<u8>>()?;
            bytes.resize(16, 0);
            m.call_method1("write", (ptr, PyBytes::new(m.py(), &bytes)))?;
            event.set_item("option", "PR_GET_NAME")?;
        }
        0x53564d41 => {
            if ptr != 0 {
                return Ok(-22);
            }
            let bytes = if name != 0 {
                string(m, name, 128)?
            } else {
                Vec::new()
            };
            event.set_item("name", String::from_utf8_lossy(&bytes))?;
            event.set_item("address", format!("{addr:#x}"))?;
            event.set_item("length", format!("{len:#x}"))?;
            m.call_method("substitute", ("prctl-vma-name",), Some(&event))?;
            return Ok(0);
        }
        3 => return Ok(1),
        4 | 38 => {
            event.set_item("option", format!("{option:#x}"))?;
            event.set_item("value", ptr)?;
            event.set_item("result", 0)?;
        }
        39 => return Ok(0),
        _ => {
            return Err(Unsupported::new_err(format!(
                "prctl option {option:#x} not modeled"
            )))
        }
    }
    m.call_method("substitute", ("prctl",), Some(&event))?;
    Ok(0)
}
pub fn writev(a: &Obj, m: &Obj, fd: u64, ptr: u64, count: u64) -> PyResult<i64> {
    let py = m.py();
    let row = a
        .getattr("fds")?
        .call_method1("get", (fd, PyDict::new(py)))?;
    let logd = row.contains("logd")?;
    let device = row
        .call_method1("get", ("file", PyDict::new(py)))?
        .call_method1("get", ("device",))?;
    let channel = py
        .import("stonemu.android.logcat")?
        .getattr("LOG_DEVICES")?
        .call_method1("get", (device,))?;
    if row.call_method1("get", ("flags", 0))?.extract::<u64>()? & 0x200000 != 0
        || !matches!(fd, 1 | 2) && !logd && channel.is_none()
    {
        return Ok(-9);
    }
    if count > 1024 {
        return Err(ExecutionError::new_err("writev iovec budget"));
    }
    if !contains(m, ptr, count * 16, 1)? {
        return Ok(-14);
    }
    let mut total = 0;
    let mut data = Vec::new();
    for i in 0..count {
        let start = ptr + i * 16;
        let base = m.call_method1("rq", (start,))?.extract::<u64>()?;
        let size = m.call_method1("rq", (start + 8,))?.extract::<u64>()?;
        if size > (16 << 20) - total {
            return Err(ExecutionError::new_err("writev size budget"));
        }
        if !contains(m, base, size, 1)? {
            return Ok(-14);
        }
        if size != 0 && (logd || !channel.is_none()) {
            let part = m.call_method1("read", (base, size))?;
            data.extend_from_slice(part.extract::<&[u8]>()?);
        }
        total += size;
    }
    if logd {
        return a
            .getattr("logcat")?
            .call_method1("datagram", (PyBytes::new(py, &data),))?
            .extract();
    }
    if !channel.is_none() {
        return a
            .getattr("logcat")?
            .call_method1("append", (channel, PyBytes::new(py, &data)))?
            .extract();
    }
    let event = PyDict::new(py);
    event.set_item("fd", fd)?;
    event.set_item("bytes", total)?;
    m.call_method("event", ("target-output",), Some(&event))?;
    Ok(total as i64)
}
