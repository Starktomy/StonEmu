//! Offline guest IPC. Socket records never open a host socket.
use crate::io::{FileTable, Pipe};
use crate::syscall::{contains, libc, ExecutionError, Unsupported};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict},
};
type Obj<'p> = Bound<'p, PyAny>;
const LIMIT: u64 = 1 << 20;
const NONBLOCK: u64 = 0x800;
const CLOEXEC: u64 = 0x80000;

fn stat<'p>(a: &Obj<'p>, mode: u32) -> PyResult<Bound<'p, PyDict>> {
    let file = PyDict::new(a.py());
    file.set_item("content", PyBytes::new(a.py(), b""))?;
    file.set_item("mode", mode)?;
    file.set_item(
        "mtime",
        a.getattr("now")?.extract::<u128>()? / 1_000_000_000,
    )?;
    Ok(file)
}
fn socket<'p>(a: &Obj<'p>, domain: u32, kind: u64, protocol: u32) -> PyResult<Bound<'p, PyDict>> {
    let record = PyDict::new(a.py());
    record.set_item("socket", true)?;
    record.set_item("domain", domain)?;
    record.set_item("type", kind)?;
    record.set_item("protocol", protocol)?;
    record.set_item("position", 0)?;
    record.set_item("eof", false)?;
    record.set_item("error", 0)?;
    Ok(record)
}
fn pair(a: &Obj, m: &Obj, table: &Obj, ptr: u64, flags: u64, duplex: bool) -> PyResult<i64> {
    if flags & !(CLOEXEC | NONBLOCK) != 0 {
        return Ok(-22);
    }
    if !contains(m, ptr, 8, 2)? {
        return Ok(-14);
    }
    let py = m.py();
    let (first, second, next) = {
        let fds = table.extract::<PyRef<'_, FileTable>>()?;
        let first = fds.vacant(a.getattr("next_fd")?.extract()?, LIMIT);
        if first >= LIMIT {
            return Ok(-24);
        }
        let second = fds.vacant(first + 1, LIMIT);
        if second >= LIMIT {
            return Ok(-24);
        }
        (first, second, fds.vacant(second + 1, LIMIT))
    };
    let forward = Py::new(py, Pipe::new(duplex))?;
    let (left, right) = if duplex {
        let reverse = Py::new(py, Pipe::new(true))?;
        let left = socket(a, 1, 5, 0)?;
        left.set_item("file", stat(a, 0o140600)?)?;
        left.set_item("duplex", true)?;
        let right = left.copy()?;
        right.set_item("pipe", &reverse)?;
        left.set_item("write_pipe", &reverse)?;
        right.set_item("write_pipe", &forward)?;
        (left, right)
    } else {
        let end = || -> PyResult<_> {
            let record = PyDict::new(py);
            let file = stat(a, 0o010600)?;
            file.set_item("inode", 0)?;
            record.set_item("file", file)?;
            Ok(record)
        };
        let right = end()?;
        right.set_item("pipe", &forward)?;
        (end()?, right)
    };
    left.set_item("pipe", forward)?;
    left.set_item("read", true)?;
    right.set_item("read", duplex)?;
    left.set_item("flags", flags & NONBLOCK)?;
    right.set_item("flags", flags & NONBLOCK | 1)?;
    let slots = [(first as i32).to_le_bytes(), (second as i32).to_le_bytes()].concat();
    m.call_method1("write", (ptr, PyBytes::new(py, &slots)))?;
    for (fd, record) in [(first, left), (second, right)] {
        table.set_item(fd, record)?;
        table.call_method1("set_flags", (fd, u8::from(flags & CLOEXEC != 0)))?;
    }
    a.setattr("next_fd", next)?;
    let fields = PyDict::new(py);
    if duplex {
        fields.set_item("domain", 1)?;
        fields.set_item("first", first)?;
        fields.set_item("second", second)?;
        fields.set_item("transport", "shared guest socket")?;
        m.call_method("substitute", ("socketpair-modeled",), Some(&fields))?;
    } else {
        fields.set_item("read_fd", first)?;
        fields.set_item("write_fd", second)?;
        fields.set_item("flags", format!("{flags:#x}"))?;
        fields.set_item("buffering", "in-process byte queue, no kernel wait queue")?;
        m.call_method("substitute", ("pipe2-modeled",), Some(&fields))?;
    }
    Ok(0)
}

pub fn dispatch(a: &Obj, m: &Obj, n: u64, [fd, x, y, z, addr, addrlen]: [u64; 6]) -> PyResult<i64> {
    let py = m.py();
    let table = a.getattr("fds")?;
    let event = PyDict::new(py);
    if n == 59 {
        return pair(a, m, &table, fd, x & 0xffffffff, false);
    }
    if n == 199 {
        if fd != 1 || x & 15 != 5 || y != 0 {
            return Ok(-97);
        }
        return pair(a, m, &table, z, x & !15, true);
    }
    if n == 198 {
        let domain = fd as u32;
        let protocol = y as u32;
        let local = domain == 1
            && x & 15 == 2
            && protocol == 0
            && a.getattr("vfs")?.getattr("resolver")?.is_truthy()?;
        event.set_item("domain", domain)?;
        event.set_item("type", format!("{x:#x}"))?;
        if !local && !a.getattr("allowed_socket_domains")?.contains(domain)? {
            event.set_item("result", "-EACCES")?;
            m.call_method("substitute", ("socket-denied",), Some(&event))?;
            return Ok(-13);
        }
        let (fd, next) = {
            let fds = table.extract::<PyRef<'_, FileTable>>()?;
            let fd = fds.vacant(a.getattr("next_fd")?.extract()?, LIMIT);
            if fd >= LIMIT {
                return Ok(-24);
            }
            (fd, fds.vacant(fd + 1, LIMIT))
        };
        let record = socket(a, domain, x, protocol)?;
        record.set_item("local_log", local)?;
        record.set_item("flags", 2 | (x & NONBLOCK))?;
        record.set_item("file", stat(a, 0o140777)?)?;
        table.set_item(fd, record)?;
        table.call_method1("set_flags", (fd, u8::from(x & CLOEXEC != 0)))?;
        a.setattr("next_fd", next)?;
        event.set_item("protocol", protocol)?;
        event.set_item("fd", fd)?;
        event.set_item("transport", "offline guest socket")?;
        m.call_method("substitute", ("socket-modeled",), Some(&event))?;
        return Ok(fd as i64);
    }
    let row = table.call_method1("get", (fd,))?;
    if n == 207 && !row.is_none() && row.contains("pipe")? {
        return libc(a, a.call_method1("_read", (fd, x, y))?);
    }
    if n == 208 {
        return Ok(if !row.is_none() && row.contains("socket")? {
            0
        } else {
            -88
        });
    }
    if row.is_none() || row.call_method1("get", ("flags", 0))?.extract::<u64>()? & 0x200000 != 0 {
        return Ok(-9);
    }
    if !row.contains("socket")? {
        return Ok(if n == 209 { -88 } else { -9 });
    }
    match n {
        203 => {
            if !row.call_method1("get", ("local_log",))?.is_truthy()? || !(3..=110).contains(&y) {
                return Ok(-13);
            }
            if !contains(m, x, y, 1)? {
                return Ok(-14);
            }
            let path = m.call_method1("read", (x, y))?.extract::<Vec<u8>>()?;
            let log = py
                .import("stonemu.android.logcat")?
                .getattr("LOGD")?
                .extract::<String>()?;
            if path[..2] != [1, 0] || path[2..].split(|&b| b == 0).next() != Some(log.as_bytes()) {
                return Ok(-13);
            }
            row.set_item("logd", true)?;
            Ok(0)
        }
        206 => {
            if y > 16 << 20 {
                return Err(ExecutionError::new_err("sendto payload budget"));
            }
            if !contains(m, x, y, 1)? {
                return Ok(-14);
            }
            event.set_item("fd", fd)?;
            event.set_item("domain", row.get_item("domain")?)?;
            event.set_item("length", y)?;
            if addr != 0 {
                if !a.getattr("offline_network")?.is_truthy()? {
                    return Err(Unsupported::new_err(
                        "sendto with destination address is not modeled",
                    ));
                }
                event.set_item("address", format!("{addr:#x}"))?;
                event.set_item("address_length", addrlen)?;
                event.set_item("result", "-ENETUNREACH")?;
                m.call_method("substitute", ("sendto-offline",), Some(&event))?;
                return Ok(-101);
            }
            if row.call_method1("get", ("local_log",))?.is_truthy()? || row.contains("pipe")? {
                return libc(a, a.call_method1("_write", (fd, x, y))?);
            }
            event.set_item("flags", z)?;
            event.set_item("result", y)?;
            m.call_method("substitute", ("sendto-modeled",), Some(&event))?;
            Ok(y as i64)
        }
        207 => Ok(-11),
        209 => {
            if !contains(m, addr, 4, 3)? {
                return Ok(-14);
            }
            let count = i32::from_le_bytes(m.call_method1("read", (addr, 4))?.extract()?).min(4);
            if count < 0 {
                return Ok(-22);
            }
            let value = match (x as u32, y as u32) {
                (1, 3) => row.get_item("type")?.extract::<u64>()? as u32 & 15,
                (1, 4) => 0,
                (1, 38) => row.get_item("protocol")?.extract::<u32>()?,
                (1, 39) => row.get_item("domain")?.extract::<u32>()?,
                _ => return Ok(-92),
            };
            if count > 0 {
                if !contains(m, z, count as u64, 2)? {
                    return Ok(-14);
                }
                m.call_method1(
                    "write",
                    (z, PyBytes::new(py, &value.to_le_bytes()[..count as usize])),
                )?;
            }
            m.call_method1("write", (addr, PyBytes::new(py, &count.to_le_bytes())))?;
            Ok(0)
        }
        _ => unreachable!(),
    }
}
