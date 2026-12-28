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
const IOV_MAX: u64 = 1024;
const PAGE_SIZE: u64 = 4096;

fn iovecs(m: &Obj, ptr: u64, count: u64) -> PyResult<Option<Vec<(u64, u64)>>> {
    let Some(size) = count.checked_mul(16) else {
        return Ok(None);
    };
    if ptr.checked_add(size).is_none() || !contains(m, ptr, size, 1)? {
        return Ok(None);
    }
    let mut vectors = Vec::with_capacity(count as usize);
    for index in 0..count {
        let start = ptr + index * 16;
        let base = m.call_method1("rq", (start,))?.extract::<u64>()?;
        let length = m.call_method1("rq", (start + 8,))?.extract::<u64>()?;
        vectors.push((base, length));
    }
    Ok(Some(vectors))
}

fn copy_iovecs(m: &Obj, local: &[(u64, u64)], remote: &[(u64, u64)], write: bool) -> PyResult<i64> {
    let (mut li, mut ri) = (0usize, 0usize);
    let (mut loff, mut roff, mut total) = (0u64, 0u64, 0u64);
    loop {
        while li < local.len() && loff >= local[li].1 {
            li += 1;
            loff = 0;
        }
        while ri < remote.len() && roff >= remote[ri].1 {
            ri += 1;
            roff = 0;
        }
        if li >= local.len() || ri >= remote.len() {
            break;
        }
        let (lbase, llen) = local[li];
        let (rbase, rlen) = remote[ri];
        let (Some(laddr), Some(raddr)) = (lbase.checked_add(loff), rbase.checked_add(roff)) else {
            return Ok(if total > 0 { total as i64 } else { -14 });
        };
        let mut size = (llen - loff).min(rlen - roff);
        size = size
            .min(PAGE_SIZE - (laddr & (PAGE_SIZE - 1)))
            .min(PAGE_SIZE - (raddr & (PAGE_SIZE - 1)));
        let (source, source_prot, target, target_prot) = if write {
            (laddr, 1, raddr, 2)
        } else {
            (raddr, 1, laddr, 2)
        };
        if !contains(m, source, size, source_prot)? || !contains(m, target, size, target_prot)? {
            return Ok(if total > 0 { total as i64 } else { -14 });
        }
        let data = m.call_method1("read", (source, size))?;
        m.call_method1("write", (target, data))?;
        if total > i64::MAX as u64 - size {
            return Ok(i64::MAX);
        }
        total += size;
        loff += size;
        roff += size;
    }
    Ok(total as i64)
}

pub fn process_vm(
    a: &Obj,
    m: &Obj,
    number: u64,
    [pid, local, lcount, remote, rcount, flags]: [u64; 6],
) -> PyResult<i64> {
    if flags != 0 || lcount > IOV_MAX || rcount > IOV_MAX {
        return Ok(-22);
    }
    if pid != a.getattr("pid")?.extract::<u64>()? {
        return Ok(-3);
    }
    if lcount == 0 || rcount == 0 {
        return Ok(0);
    }
    let Some(local_iovecs) = iovecs(m, local, lcount)? else {
        return Ok(-14);
    };
    let Some(remote_iovecs) = iovecs(m, remote, rcount)? else {
        return Ok(-14);
    };
    copy_iovecs(m, &local_iovecs, &remote_iovecs, number == 271)
}

pub fn writev(a: &Obj, m: &Obj, fd: u64, ptr: u64, count: u64) -> PyResult<i64> {
    let py = m.py();
    if let Some(result) = crate::transport::writev_host(a, m, fd, ptr, count)? {
        return Ok(result);
    }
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
