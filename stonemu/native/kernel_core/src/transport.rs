//! Guest IPC and explicit host-backed IP sockets. Without `host_network`,
//! socket records stay the offline in-process model and never open a host fd.
use crate::io::{FileTable, Pipe};
use crate::syscall::{contains, libc, ExecutionError, Unsupported};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PyList},
};
type Obj<'p> = Bound<'p, PyAny>;
const LIMIT: u64 = 1 << 20;
const NONBLOCK: u64 = 0x800;
const CLOEXEC: u64 = 0x80000;
const O_RDWR: u64 = 2;
const O_PATH: u64 = 0x200000;
const MAX_IO: u64 = 16 << 20;
const IOV_MAX: u64 = 1024;
const MSG_DONTWAIT: u64 = 0x40;
const POLLIN: u32 = 1;
const POLLOUT: u32 = 4;
const EAGAIN: i64 = 11;
const EBADF: i64 = 9;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const EMFILE: i64 = 24;
const ENOSYS: i64 = 38;
const ENOTSOCK: i64 = 88;
const EOPNOTSUPP: i64 = 95;
const EINPROGRESS: i64 = 115;

enum Attempt {
    Done(i64),
}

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

fn get_opt<'p>(row: &Obj<'p>, key: &str) -> PyResult<Option<Bound<'p, PyAny>>> {
    let value = row.call_method1("get", (key,))?;
    if value.is_none() {
        Ok(None)
    } else {
        Ok(Some(value))
    }
}
fn get_u64(row: &Obj, key: &str, default: u64) -> PyResult<u64> {
    row.call_method1("get", (key, default))?.extract()
}
fn backend<'p>(row: &Obj<'p>) -> PyResult<Option<Obj<'p>>> {
    for key in ["host", "dns_proxy"] {
        if let Some(value) = get_opt(row, key)? {
            return Ok(Some(value));
        }
    }
    Ok(None)
}
fn is_nonblock(row: &Obj) -> PyResult<bool> {
    Ok(get_u64(row, "flags", 0)? & NONBLOCK != 0)
}
fn timeout_attr(host: &Obj, name: &str) -> PyResult<Option<u64>> {
    let value = host.getattr(name)?;
    if value.is_none() {
        Ok(None)
    } else {
        Ok(Some(value.extract::<u64>()?))
    }
}
fn read_u32(m: &Obj, ptr: u64) -> PyResult<u32> {
    let data = m.call_method1("read", (ptr, 4))?;
    Ok(u32::from_le_bytes(data.extract::<[u8; 4]>()?))
}
fn read_u64(m: &Obj, ptr: u64) -> PyResult<u64> {
    let data = m.call_method1("read", (ptr, 8))?;
    Ok(u64::from_le_bytes(data.extract::<[u8; 8]>()?))
}
fn write_u32(m: &Obj, ptr: u64, value: u32) -> PyResult<()> {
    m.call_method1("write", (ptr, PyBytes::new(m.py(), &value.to_le_bytes())))?;
    Ok(())
}
fn write_u64(m: &Obj, ptr: u64, value: u64) -> PyResult<()> {
    m.call_method1("write", (ptr, PyBytes::new(m.py(), &value.to_le_bytes())))?;
    Ok(())
}

fn read_sockaddr_arg(m: &Obj, ptr: u64, len: u64) -> PyResult<Result<Vec<u8>, i64>> {
    if len < 2 || len > 256 {
        return Ok(Err(-EINVAL));
    }
    if !contains(m, ptr, len, 1)? {
        return Ok(Err(-EFAULT));
    }
    let data = m.call_method1("read", (ptr, len))?.extract::<Vec<u8>>()?;
    Ok(Ok(data))
}
fn write_sockaddr_arg(m: &Obj, ptr: u64, len_ptr: u64, raw: &[u8]) -> PyResult<i64> {
    if len_ptr == 0 || !contains(m, len_ptr, 4, 3)? {
        return Ok(-EFAULT);
    }
    if ptr == 0 {
        return Ok(-EFAULT);
    }
    let initial = read_u32(m, len_ptr)?;
    let take = (initial as usize).min(raw.len());
    if take > 0 {
        if !contains(m, ptr, take as u64, 2)? {
            return Ok(-EFAULT);
        }
        m.call_method1("write", (ptr, PyBytes::new(m.py(), &raw[..take])))?;
    }
    write_u32(m, len_ptr, raw.len() as u32)?;
    Ok(0)
}
fn read_sockaddr_out_capacity(m: &Obj, ptr: u64, len_ptr: u64) -> PyResult<Result<u32, i64>> {
    if ptr == 0 {
        return Ok(Ok(0));
    }
    if len_ptr == 0 || !contains(m, len_ptr, 4, 3)? {
        return Ok(Err(-EFAULT));
    }
    Ok(Ok(read_u32(m, len_ptr)?))
}

fn block_socket(
    a: &Obj,
    m: &Obj,
    explicit: bool,
    row: &Obj,
    host: &Obj,
    fd: u64,
    op: &str,
    args: [u64; 6],
    events: u32,
    timeout_ns: Option<u64>,
    timeout_result: i64,
    flags: u64,
) -> PyResult<i64> {
    if is_nonblock(row)? || flags & MSG_DONTWAIT != 0 {
        return Ok(-EAGAIN);
    }
    let scheduler = a.getattr("scheduler")?;
    if scheduler.is_none() || !scheduler.getattr("running")?.is_truthy()? {
        return Err(Unsupported::new_err(
            "blocking host socket operation requires an active task scheduler",
        ));
    }
    let wait = PyDict::new(m.py());
    wait.set_item("fd", fd)?;
    wait.set_item("op", op)?;
    wait.set_item("args", PyList::new(m.py(), args)?)?;
    wait.set_item("host", host)?;
    wait.set_item("events", events)?;
    wait.set_item("timeout_ns", timeout_ns)?;
    wait.set_item("timeout_result", timeout_result)?;
    crate::wait::block(&scheduler, "socket", &wait, 1, None, explicit)?;
    Ok(0)
}

fn log_host(m: &Obj, op: &str, fields: &[(&str, String)]) -> PyResult<()> {
    let event = PyDict::new(m.py());
    event.set_item("op", op)?;
    for (key, value) in fields {
        event.set_item(*key, value.as_str())?;
    }
    m.call_method("substitute", ("host-network",), Some(&event))?;
    Ok(())
}

fn pair(a: &Obj, m: &Obj, table: &Obj, ptr: u64, flags: u64, duplex: bool, kind: u64) -> PyResult<i64> {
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
    let packet = kind != 1;
    let forward = Py::new(py, Pipe::new(duplex && packet))?;
    let (left, right) = if duplex {
        let reverse = Py::new(py, Pipe::new(packet))?;
        let left = socket(a, 1, kind, 0)?;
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

fn allocate_fd(a: &Obj, table: &Obj) -> PyResult<Option<(u64, u64)>> {
    let fds = table.extract::<PyRef<'_, FileTable>>()?;
    let fd = fds.vacant(a.getattr("next_fd")?.extract()?, LIMIT);
    if fd >= LIMIT {
        return Ok(None);
    }
    let next = fds.vacant(fd + 1, LIMIT);
    Ok(Some((fd, next)))
}

fn install_host_record(
    a: &Obj,
    table: &Obj,
    fd: u64,
    next: u64,
    domain: u32,
    kind: u64,
    protocol: u32,
    host: &Obj,
    flags: u64,
    cloexec: bool,
) -> PyResult<()> {
    let record = socket(a, domain, kind, protocol)?;
    record.set_item("host", host)?;
    record.set_item("flags", flags)?;
    record.set_item("file", stat(a, 0o140777)?)?;
    table.set_item(fd, record)?;
    table.call_method1("set_flags", (fd, u8::from(cloexec)))?;
    a.setattr("next_fd", next)?;
    Ok(())
}

fn unix_target(raw: &[u8]) -> Option<(String, bool)> {
    if raw.len() < 3 || u16::from_le_bytes([raw[0], raw[1]]) != 1 {
        return None;
    }
    let body = &raw[2..];
    if body[0] == 0 {
        let end = body[1..]
            .iter()
            .position(|&b| b == 0)
            .map(|i| i + 1)
            .unwrap_or(body.len());
        Some((String::from_utf8_lossy(&body[1..end]).into_owned(), true))
    } else {
        let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
        Some((String::from_utf8_lossy(&body[..end]).into_owned(), false))
    }
}

fn is_dns_proxy_path(path: &str, abstract_path: bool) -> bool {
    let trimmed = path.trim_matches('\0');
    trimmed == "/dev/socket/dnsproxyd"
        || (abstract_path && (trimmed == "dnsproxyd" || trimmed == "/dev/socket/dnsproxyd"))
}

fn gather_iovecs_data(m: &Obj, ptr: u64, count: u64) -> PyResult<Result<Vec<u8>, i64>> {
    if count > IOV_MAX {
        return Ok(Err(-EINVAL));
    }
    if count == 0 {
        return Ok(Ok(Vec::new()));
    }
    if ptr == 0 || !contains(m, ptr, count * 16, 1)? {
        return Ok(Err(-EFAULT));
    }
    let mut data = Vec::new();
    let mut total = 0u64;
    for i in 0..count {
        let base = read_u64(m, ptr + i * 16)?;
        let len = read_u64(m, ptr + i * 16 + 8)?;
        total = match total.checked_add(len) {
            Some(value) if value <= MAX_IO => value,
            _ => return Err(ExecutionError::new_err("socket iovec budget")),
        };
        if len == 0 {
            continue;
        }
        if !contains(m, base, len, 1)? {
            return Ok(Err(-EFAULT));
        }
        let part = m.call_method1("read", (base, len))?.extract::<Vec<u8>>()?;
        data.extend_from_slice(&part);
    }
    Ok(Ok(data))
}

struct MsgHdr {
    name_ptr: u64,
    name_len: u32,
    iov_ptr: u64,
    iov_len: u64,
    control_ptr: u64,
    control_len: u64,
}

fn read_msghdr(m: &Obj, ptr: u64) -> PyResult<Result<MsgHdr, i64>> {
    if ptr == 0 || !contains(m, ptr, 56, 1)? {
        return Ok(Err(-EFAULT));
    }
    let header = MsgHdr {
        name_ptr: read_u64(m, ptr)?,
        name_len: read_u32(m, ptr + 8)?,
        iov_ptr: read_u64(m, ptr + 16)?,
        iov_len: read_u64(m, ptr + 24)?,
        control_ptr: read_u64(m, ptr + 32)?,
        control_len: read_u64(m, ptr + 40)?,
    };
    Ok(Ok(header))
}

fn read_guest_data(m: &Obj, ptr: u64, len: u64) -> PyResult<Result<Vec<u8>, i64>> {
    if len > MAX_IO {
        return Err(ExecutionError::new_err("socket payload budget"));
    }
    if len == 0 {
        return Ok(Ok(Vec::new()));
    }
    if !contains(m, ptr, len, 1)? {
        return Ok(Err(-EFAULT));
    }
    Ok(Ok(m
        .call_method1("read", (ptr, len))?
        .extract::<Vec<u8>>()?))
}

fn recv_attempt(_a: &Obj, m: &Obj, host: &Obj, args: &[u64; 6]) -> PyResult<Attempt> {
    let buf = args[1];
    let len = args[2];
    let flags = args[3];
    let addr_ptr = args[4];
    let addrlen_ptr = args[5];
    if len > MAX_IO {
        return Err(ExecutionError::new_err("socket recv budget"));
    }
    if len > 0 && !contains(m, buf, len, 2)? {
        return Ok(Attempt::Done(-EFAULT));
    }
    if addr_ptr != 0 {
        if addrlen_ptr == 0 || !contains(m, addrlen_ptr, 4, 3)? {
            return Ok(Attempt::Done(-EFAULT));
        }
    }
    let res = host.call_method1("recv", (len, flags))?;
    let data_obj = res.get_item(0)?;
    let raw_obj = res.get_item(1)?;
    let errno: i64 = res.get_item(2)?.extract()?;
    if errno != 0 {
        return Ok(Attempt::Done(-errno));
    }
    let data = data_obj.extract::<Vec<u8>>()?;
    if !data.is_empty() {
        m.call_method1("write", (buf, PyBytes::new(m.py(), &data)))?;
    }
    if addr_ptr != 0 {
        let raw = if raw_obj.is_none() {
            Vec::new()
        } else {
            raw_obj.extract::<Vec<u8>>()?
        };
        let written = write_sockaddr_arg(m, addr_ptr, addrlen_ptr, &raw)?;
        if written != 0 {
            return Ok(Attempt::Done(written));
        }
    }
    Ok(Attempt::Done(data.len() as i64))
}

fn dns_recv_attempt(m: &Obj, proxy: &Obj, args: &[u64; 6]) -> PyResult<Attempt> {
    let buf = args[1];
    let len = args[2];
    let flags = args[3];
    if len > MAX_IO {
        return Err(ExecutionError::new_err("socket recv budget"));
    }
    if len > 0 && !contains(m, buf, len, 2)? {
        return Ok(Attempt::Done(-EFAULT));
    }
    let res = proxy.call_method1("read", (len, flags))?;
    let data_obj = res.get_item(0)?;
    let errno: i64 = res.get_item(1)?.extract()?;
    if errno != 0 {
        return Ok(Attempt::Done(-errno));
    }
    let data = data_obj.extract::<Vec<u8>>()?;
    if !data.is_empty() {
        m.call_method1("write", (buf, PyBytes::new(m.py(), &data)))?;
    }
    Ok(Attempt::Done(data.len() as i64))
}

fn send_attempt(_a: &Obj, m: &Obj, host: &Obj, op: &str, args: &[u64; 6]) -> PyResult<Attempt> {
    let (data, flags, raw_addr) = match op {
        "sendto" => {
            let len = args[2];
            if len > MAX_IO {
                return Err(ExecutionError::new_err("sendto payload budget"));
            }
            let data = match read_guest_data(m, args[1], len)? {
                Ok(value) => value,
                Err(code) => return Ok(Attempt::Done(code)),
            };
            let mut raw = None;
            if args[4] != 0 {
                match read_sockaddr_arg(m, args[4], args[5])? {
                    Ok(value) => raw = Some(value),
                    Err(code) => return Ok(Attempt::Done(code)),
                }
            }
            (data, args[3], raw)
        }
        "write" => {
            let len = args[2];
            let data = match read_guest_data(m, args[1], len)? {
                Ok(value) => value,
                Err(code) => return Ok(Attempt::Done(code)),
            };
            (data, 0, None)
        }
        "writev" => {
            let data = match gather_iovecs_data(m, args[1], args[2])? {
                Ok(value) => value,
                Err(code) => return Ok(Attempt::Done(code)),
            };
            (data, 0, None)
        }
        "sendmsg" => {
            let header = match read_msghdr(m, args[1])? {
                Ok(value) => value,
                Err(code) => return Ok(Attempt::Done(code)),
            };
            if header.control_len != 0 {
                if header.control_ptr == 0 {
                    return Ok(Attempt::Done(-EINVAL));
                }
                return Err(Unsupported::new_err(
                    "sendmsg ancillary control data is not modeled",
                ));
            }
            let data = match gather_iovecs_data(m, header.iov_ptr, header.iov_len)? {
                Ok(value) => value,
                Err(code) => return Ok(Attempt::Done(code)),
            };
            let mut raw = None;
            if header.name_ptr != 0 && header.name_len != 0 {
                if header.name_len as u64 > 256 {
                    return Ok(Attempt::Done(-EINVAL));
                }
                if !contains(m, header.name_ptr, header.name_len as u64, 1)? {
                    return Ok(Attempt::Done(-EFAULT));
                }
                raw = Some(
                    m.call_method1("read", (header.name_ptr, header.name_len as u64))?
                        .extract::<Vec<u8>>()?,
                );
            }
            (data, args[2], raw)
        }
        _ => return Ok(Attempt::Done(-EINVAL)),
    };
    let py = m.py();
    let raw_obj = match raw_addr {
        Some(value) => PyBytes::new(py, &value).into_any(),
        None => py.None().into_bound(py),
    };
    let res = host.call_method1("send", (PyBytes::new(py, &data), flags, raw_obj))?;
    let count: i64 = res.get_item(0)?.extract()?;
    let errno: i64 = res.get_item(1)?.extract()?;
    Ok(Attempt::Done(if errno != 0 { -errno } else { count }))
}

fn dns_send_attempt(m: &Obj, proxy: &Obj, op: &str, args: &[u64; 6]) -> PyResult<Attempt> {
    let data = match op {
        "write" => match read_guest_data(m, args[1], args[2])? {
            Ok(value) => value,
            Err(code) => return Ok(Attempt::Done(code)),
        },
        "writev" => match gather_iovecs_data(m, args[1], args[2])? {
            Ok(value) => value,
            Err(code) => return Ok(Attempt::Done(code)),
        },
        _ => return Ok(Attempt::Done(-EOPNOTSUPP)),
    };
    let res = proxy.call_method1("write", (PyBytes::new(m.py(), &data), 0))?;
    let count: i64 = res.get_item(0)?.extract()?;
    let errno: i64 = res.get_item(1)?.extract()?;
    Ok(Attempt::Done(if errno != 0 { -errno } else { count }))
}

fn recvmsg_attempt(_a: &Obj, m: &Obj, host: &Obj, args: &[u64; 6]) -> PyResult<Attempt> {
    let ptr = args[1];
    let header = match read_msghdr(m, ptr)? {
        Ok(value) => value,
        Err(code) => return Ok(Attempt::Done(code)),
    };
    if header.control_len != 0 && header.control_ptr == 0 {
        return Ok(Attempt::Done(-EINVAL));
    }
    let mut total = 0u64;
    let mut vecs = Vec::new();
    if header.iov_len > IOV_MAX {
        return Ok(Attempt::Done(-EINVAL));
    }
    if header.iov_len > 0 {
        if header.iov_ptr == 0 || !contains(m, header.iov_ptr, header.iov_len * 16, 1)? {
            return Ok(Attempt::Done(-EFAULT));
        }
        for i in 0..header.iov_len {
            let base = read_u64(m, header.iov_ptr + i * 16)?;
            let len = read_u64(m, header.iov_ptr + i * 16 + 8)?;
            total = match total.checked_add(len) {
                Some(value) if value <= MAX_IO => value,
                _ => return Err(ExecutionError::new_err("socket recvmsg budget")),
            };
            if len > 0 && !contains(m, base, len, 2)? {
                return Ok(Attempt::Done(-EFAULT));
            }
            vecs.push((base, len));
        }
    }
    if header.name_ptr != 0 && header.name_len > 0 {
        let take = (header.name_len as u64).min(256);
        if !contains(m, header.name_ptr, take, 2)? {
            return Ok(Attempt::Done(-EFAULT));
        }
    }
    let res = host.call_method1("recv", (total, args[2]))?;
    let data_obj = res.get_item(0)?;
    let raw_obj = res.get_item(1)?;
    let errno: i64 = res.get_item(2)?.extract()?;
    if errno != 0 {
        return Ok(Attempt::Done(-errno));
    }
    let data = data_obj.extract::<Vec<u8>>()?;
    let mut offset = 0usize;
    for (base, len) in vecs {
        if offset >= data.len() {
            break;
        }
        let take = (len as usize).min(data.len() - offset);
        if take > 0 {
            m.call_method1(
                "write",
                (base, PyBytes::new(m.py(), &data[offset..offset + take])),
            )?;
            offset += take;
        }
    }
    if header.name_ptr != 0 {
        let raw = if raw_obj.is_none() {
            Vec::new()
        } else {
            raw_obj.extract::<Vec<u8>>()?
        };
        let initial = header.name_len as usize;
        let take = initial.min(raw.len());
        if take > 0 {
            m.call_method1(
                "write",
                (header.name_ptr, PyBytes::new(m.py(), &raw[..take])),
            )?;
        }
        write_u32(m, ptr + 8, raw.len() as u32)?;
    }
    write_u64(m, ptr + 40, 0)?;
    write_u32(m, ptr + 48, 0)?;
    Ok(Attempt::Done(data.len() as i64))
}

fn readv_attempt(_a: &Obj, m: &Obj, host: &Obj, args: &[u64; 6]) -> PyResult<Attempt> {
    let count = args[2];
    if count > IOV_MAX {
        return Ok(Attempt::Done(-EINVAL));
    }
    if count == 0 {
        return Ok(Attempt::Done(0));
    }
    let iov_ptr = args[1];
    if iov_ptr == 0 || !contains(m, iov_ptr, count * 16, 1)? {
        return Ok(Attempt::Done(-EFAULT));
    }
    let mut vecs = Vec::new();
    let mut total = 0u64;
    for i in 0..count {
        let base = read_u64(m, iov_ptr + i * 16)?;
        let len = read_u64(m, iov_ptr + i * 16 + 8)?;
        total = match total.checked_add(len) {
            Some(value) if value <= MAX_IO => value,
            _ => return Err(ExecutionError::new_err("socket readv budget")),
        };
        if len > 0 && !contains(m, base, len, 2)? {
            return Ok(Attempt::Done(-EFAULT));
        }
        vecs.push((base, len));
    }
    let res = host.call_method1("recv", (total, 0))?;
    let data_obj = res.get_item(0)?;
    let errno: i64 = res.get_item(2)?.extract()?;
    if errno != 0 {
        return Ok(Attempt::Done(-errno));
    }
    let data = data_obj.extract::<Vec<u8>>()?;
    let mut offset = 0usize;
    for (base, len) in vecs {
        if offset >= data.len() {
            break;
        }
        let take = (len as usize).min(data.len() - offset);
        if take > 0 {
            m.call_method1(
                "write",
                (base, PyBytes::new(m.py(), &data[offset..offset + take])),
            )?;
            offset += take;
        }
    }
    Ok(Attempt::Done(data.len() as i64))
}

fn accept_attempt(a: &Obj, m: &Obj, host: &Obj, args: &[u64; 6]) -> PyResult<Attempt> {
    let addr_ptr = args[1];
    let addrlen_ptr = args[2];
    let flags = if args[3] != 0 { args[3] } else { 0 };
    if flags & !(NONBLOCK | CLOEXEC) != 0 {
        return Ok(Attempt::Done(-EINVAL));
    }
    if let Err(code) = read_sockaddr_out_capacity(m, addr_ptr, addrlen_ptr)? {
        return Ok(Attempt::Done(code));
    }
    let res = host.call_method0("accept")?;
    let client_obj = res.get_item(0)?;
    let raw_obj = res.get_item(1)?;
    let errno: i64 = res.get_item(2)?.extract()?;
    if errno != 0 {
        return Ok(Attempt::Done(-errno));
    }
    if client_obj.is_none() {
        return Ok(Attempt::Done(-EBADF));
    }
    if addr_ptr != 0 {
        let raw = if raw_obj.is_none() {
            Vec::new()
        } else {
            raw_obj.extract::<Vec<u8>>()?
        };
        let written = write_sockaddr_arg(m, addr_ptr, addrlen_ptr, &raw)?;
        if written != 0 {
            let _ = client_obj.call_method0("close");
            return Ok(Attempt::Done(written));
        }
    }
    let table = a.getattr("fds")?;
    let Some((fd, next)) = allocate_fd(a, &table)? else {
        let _ = client_obj.call_method0("close");
        return Ok(Attempt::Done(-EMFILE));
    };
    let domain: u32 = host.getattr("domain")?.extract()?;
    let kind: u32 = host.getattr("socktype")?.extract()?;
    let protocol: u32 = host.getattr("protocol")?.extract()?;
    let fd_flags = O_RDWR | (flags & NONBLOCK);
    install_host_record(
        a,
        &table,
        fd,
        next,
        domain,
        kind as u64,
        protocol,
        &client_obj,
        fd_flags,
        flags & CLOEXEC != 0,
    )?;
    log_host(
        m,
        "accept",
        &[
            ("fd", fd.to_string()),
            ("result", "0".to_string()),
            ("domain", domain.to_string()),
        ],
    )?;
    Ok(Attempt::Done(fd as i64))
}

fn host_retry(a: &Obj, m: &Obj, host: &Obj, op: &str, args: &[u64; 6]) -> PyResult<Option<i64>> {
    let attempt = match op {
        "connect" => {
            let res = host.call_method0("connect_complete")?;
            let done: bool = res.get_item(0)?.extract()?;
            let errno: i64 = res.get_item(1)?.extract()?;
            if !done {
                return Ok(None);
            }
            Attempt::Done(if errno == 0 { 0 } else { -errno })
        }
        "recv" | "recvfrom" => recv_attempt(a, m, host, args)?,
        "sendto" | "write" | "writev" | "sendmsg" => send_attempt(a, m, host, op, args)?,
        "read" => recv_attempt(a, m, host, args)?,
        "readv" => readv_attempt(a, m, host, args)?,
        "recvmsg" => recvmsg_attempt(a, m, host, args)?,
        "accept" => accept_attempt(a, m, host, args)?,
        _ => return Ok(Some(-ENOSYS)),
    };
    let Attempt::Done(value) = attempt;
    if value == -EAGAIN {
        Ok(None)
    } else {
        Ok(Some(value))
    }
}

fn dns_retry(_a: &Obj, m: &Obj, proxy: &Obj, op: &str, args: &[u64; 6]) -> PyResult<Option<i64>> {
    let attempt = match op {
        "read" => dns_recv_attempt(m, proxy, args)?,
        "write" | "writev" => dns_send_attempt(m, proxy, op, args)?,
        _ => return Ok(Some(-EOPNOTSUPP)),
    };
    let Attempt::Done(value) = attempt;
    if value == -EAGAIN {
        Ok(None)
    } else {
        Ok(Some(value))
    }
}

fn host_bind(a: &Obj, m: &Obj, host: &Obj, raw: &[u8]) -> PyResult<i64> {
    let errno: i64 = host
        .call_method1("bind", (PyBytes::new(m.py(), raw),))?
        .extract()?;
    if errno != 0 {
        return Ok(-errno);
    }
    log_host(m, "bind", &[("result", "0".to_string())])?;
    let _ = a;
    Ok(0)
}

fn connect_syscall(
    a: &Obj,
    m: &Obj,
    explicit: bool,
    fd: u64,
    row: &Obj,
    args: [u64; 6],
) -> PyResult<i64> {
    if let Some(host) = get_opt(row, "host")? {
        let raw = match read_sockaddr_arg(m, args[1], args[2])? {
            Ok(value) => value,
            Err(code) => return Ok(code),
        };
        let errno: i64 = host
            .call_method1("connect", (PyBytes::new(m.py(), &raw),))?
            .extract()?;
        if errno == 0 {
            log_host(
                m,
                "connect",
                &[("fd", fd.to_string()), ("result", "0".to_string())],
            )?;
            return Ok(0);
        }
        if errno == EINPROGRESS {
            if is_nonblock(row)? {
                return Ok(-EINPROGRESS);
            }
            let timeout = timeout_attr(&host, "sndtimeout_ns")?;
            return block_socket(
                a,
                m,
                explicit,
                row,
                &host,
                fd,
                "connect",
                args,
                POLLOUT,
                timeout,
                -EINPROGRESS,
                0,
            );
        }
        return Ok(-errno);
    }
    if let Some(proxy) = get_opt(row, "dns_proxy")? {
        let _ = proxy;
        return Ok(0);
    }
    let domain = get_u64(row, "domain", 0)? as u32;
    let kind = get_u64(row, "type", 0)? & 15;
    let host_network = a.getattr("host_network")?;
    if !host_network.is_none() && domain == 1 && kind == 1 {
        if args[2] < 2 || args[2] > 256 || !contains(m, args[1], args[2], 1)? {
            return Ok(-EFAULT);
        }
        let raw = m
            .call_method1("read", (args[1], args[2]))?
            .extract::<Vec<u8>>()?;
        if let Some((path, abstract_path)) = unix_target(&raw) {
            if is_dns_proxy_path(&path, abstract_path) {
                let proxy = host_network.call_method0("dns_proxy")?;
                row.set_item("dns_proxy", proxy)?;
                row.set_item("connected", true)?;
                log_host(
                    m,
                    "connect",
                    &[
                        ("fd", fd.to_string()),
                        ("result", "0".to_string()),
                        ("target", "dnsproxyd".to_string()),
                    ],
                )?;
                return Ok(0);
            }
            let event = PyDict::new(m.py());
            event.set_item("fd", fd)?;
            event.set_item("path", path.chars().take(128).collect::<String>())?;
            event.set_item("abstract", abstract_path)?;
            event.set_item("result", "-ENOENT")?;
            m.call_method("substitute", ("unix-connect-unmodeled",), Some(&event))?;
        }
        return Ok(-2);
    }
    let local_log = row.call_method1("get", ("local_log", false))?.is_truthy()?;
    if !local_log || !(3..=110).contains(&args[2]) {
        return Ok(-13);
    }
    if !contains(m, args[1], args[2], 1)? {
        return Ok(-14);
    }
    let path = m
        .call_method1("read", (args[1], args[2]))?
        .extract::<Vec<u8>>()?;
    let log = m
        .py()
        .import("stonemu.android.logcat")?
        .getattr("LOGD")?
        .extract::<String>()?;
    if path[..2] != [1, 0] || path[2..].split(|&b| b == 0).next() != Some(log.as_bytes()) {
        return Ok(-13);
    }
    row.set_item("logd", true)?;
    Ok(0)
}

pub fn dispatch(a: &Obj, m: &Obj, n: u64, args: [u64; 6], explicit: bool) -> PyResult<i64> {
    let [fd, x, y, z, addr, addrlen] = args;
    let py = m.py();
    let table = a.getattr("fds")?;
    let event = PyDict::new(py);
    if n == 59 {
        return pair(a, m, &table, fd, x & 0xffffffff, false, 0);
    }
    if n == 199 {
        let kind = x & 15;
        if fd != 1 || !matches!(kind, 1 | 2 | 5) || y != 0 {
            return Ok(-97);
        }
        return pair(a, m, &table, z, x & !15, true, kind);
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
        let host_network = a.getattr("host_network")?;
        if !host_network.is_none() && (domain == 2 || domain == 10) {
            let kind_flags = x & 0xffffffff;
            if kind_flags & !(15 | NONBLOCK | CLOEXEC) != 0 {
                return Ok(-EINVAL);
            }
            let Some((slot, next)) = allocate_fd(a, &table)? else {
                return Ok(-24);
            };
            let base_kind = kind_flags & 15;
            let result = host_network.call_method1("socket", (domain, base_kind, protocol))?;
            let host_obj = result.get_item(0)?;
            let errno: i64 = result.get_item(1)?.extract()?;
            if host_obj.is_none() {
                event.set_item("result", format!("-{errno}"))?;
                m.call_method("substitute", ("socket-host",), Some(&event))?;
                return Ok(-errno);
            }
            let actual_protocol: u32 = host_obj.getattr("protocol")?.extract()?;
            install_host_record(
                a,
                &table,
                slot,
                next,
                domain,
                base_kind,
                actual_protocol,
                &host_obj,
                O_RDWR | (kind_flags & NONBLOCK),
                kind_flags & CLOEXEC != 0,
            )?;
            event.set_item("protocol", protocol)?;
            event.set_item("fd", slot)?;
            event.set_item("transport", "host socket")?;
            m.call_method("substitute", ("socket-host",), Some(&event))?;
            return Ok(slot as i64);
        }
        let (slot, next) = {
            let fds = table.extract::<PyRef<'_, FileTable>>()?;
            let slot = fds.vacant(a.getattr("next_fd")?.extract()?, LIMIT);
            if slot >= LIMIT {
                return Ok(-24);
            }
            (slot, fds.vacant(slot + 1, LIMIT))
        };
        let record = socket(a, domain, x, protocol)?;
        record.set_item("local_log", local)?;
        record.set_item("flags", 2 | (x & NONBLOCK))?;
        record.set_item("file", stat(a, 0o140777)?)?;
        table.set_item(slot, record)?;
        table.call_method1("set_flags", (slot, u8::from(x & CLOEXEC != 0)))?;
        a.setattr("next_fd", next)?;
        event.set_item("protocol", protocol)?;
        event.set_item("fd", slot)?;
        event.set_item("transport", "offline guest socket")?;
        m.call_method("substitute", ("socket-modeled",), Some(&event))?;
        return Ok(slot as i64);
    }
    let row = table.call_method1("get", (fd,))?;
    if n == 207 && !row.is_none() && row.contains("pipe")? {
        return libc(a, a.call_method1("_read", (fd, x, y))?);
    }
    if n == 210 {
        if row.is_none() {
            return Ok(-EBADF);
        }
        if let Some(host) = backend(&row)? {
            let how = x;
            let errno: i64 = host.call_method1("shutdown", (how,))?.extract()?;
            return Ok(-errno);
        }
        return Ok(if row.contains("socket")? { 0 } else { -88 });
    }
    if n == 204 || n == 205 {
        if row.is_none() || !row.contains("socket")? {
            return Ok(if row.is_none() { -EBADF } else { -ENOTSOCK });
        }
        let row_flags = get_u64(&row, "flags", 0)?;
        if row_flags & O_PATH != 0 {
            return Ok(-EBADF);
        }
        if let Some(host) = backend(&row)? {
            let method = if n == 204 {
                "getsockname"
            } else {
                "getpeername"
            };
            let res = host.call_method0(method)?;
            let raw_obj = res.get_item(0)?;
            let errno: i64 = res.get_item(1)?.extract()?;
            if errno != 0 {
                return Ok(-errno);
            }
            let raw = raw_obj.extract::<Vec<u8>>()?;
            return write_sockaddr_arg(m, x, y, &raw);
        }
        return Err(Unsupported::new_err(if n == 204 {
            "getsockname on a modeled socket requires host_network"
        } else {
            "getpeername on a modeled socket requires host_network"
        }));
    }
    if n == 200 || n == 201 || n == 202 || n == 242 || n == 203 {
        if row.is_none() || get_u64(&row, "flags", 0)? & O_PATH != 0 {
            return Ok(-EBADF);
        }
        if !row.contains("socket")? {
            return Ok(if n == 203 { -13 } else { -ENOTSOCK });
        }
        if n == 203 {
            return connect_syscall(a, m, explicit, fd, &row, args);
        }
        let Some(host) = get_opt(&row, "host")? else {
            return Err(Unsupported::new_err(
                "socket address operation on a modeled socket requires host_network",
            ));
        };
        if n == 200 {
            let raw = match read_sockaddr_arg(m, x, y)? {
                Ok(value) => value,
                Err(code) => return Ok(code),
            };
            return host_bind(a, m, &host, &raw);
        }
        if n == 201 {
            let errno: i64 = host.call_method1("listen", (x as i64,))?.extract()?;
            if errno == 0 {
                log_host(
                    m,
                    "listen",
                    &[("fd", fd.to_string()), ("result", "0".to_string())],
                )?;
            }
            return Ok(-errno);
        }
        let mut accept_args = args;
        if n == 202 {
            accept_args[3] = 0;
        }
        let attempt = accept_attempt(a, m, &host, &accept_args)?;
        let Attempt::Done(value) = attempt;
        if value == -EAGAIN {
            let timeout = timeout_attr(&host, "rcvtimeout_ns")?;
            return block_socket(
                a,
                m,
                explicit,
                &row,
                &host,
                fd,
                "accept",
                accept_args,
                POLLIN,
                timeout,
                -EAGAIN,
                0,
            );
        }
        return Ok(value);
    }
    if row.is_none() || get_u64(&row, "flags", 0)? & O_PATH != 0 {
        return Ok(-EBADF);
    }
    if !row.contains("socket")? {
        return Ok(if n == 209 { -88 } else { -EBADF });
    }
    match n {
        206 => {
            if let Some(host) = get_opt(&row, "host")? {
                return send_or_wait(a, m, explicit, fd, &row, &host, "sendto", args, args[3]);
            }
            if let Some(proxy) = get_opt(&row, "dns_proxy")? {
                return send_or_wait_dns(a, m, explicit, fd, &row, &proxy, "write", args);
            }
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
        207 => {
            if let Some(host) = get_opt(&row, "host")? {
                return recv_or_wait(a, m, explicit, fd, &row, &host, "recvfrom", args);
            }
            if let Some(proxy) = get_opt(&row, "dns_proxy")? {
                return recv_or_wait_dns(a, m, explicit, fd, &row, &proxy, "read", args);
            }
            Ok(-EAGAIN)
        }
        208 => {
            if let Some(host) = backend(&row)? {
                let count = addr;
                if count > 65536 {
                    return Ok(-EINVAL);
                }
                if count > 0 && !contains(m, z, count, 1)? {
                    return Ok(-EFAULT);
                }
                let data = if count > 0 {
                    m.call_method1("read", (z, count))?.extract::<Vec<u8>>()?
                } else {
                    Vec::new()
                };
                let errno: i64 = host
                    .call_method1("setsockopt", (x as u32, y as u32, PyBytes::new(py, &data)))?
                    .extract()?;
                if errno != 0 {
                    return Ok(-errno);
                }
                return Ok(0);
            }
            // Preserve the offline model: option updates are accepted as no-ops.
            Ok(0)
        }
        209 => {
            if let Some(host) = backend(&row)? {
                if !contains(m, addr, 4, 3)? {
                    return Ok(-EFAULT);
                }
                let cap = read_u32(m, addr)? as i64;
                if cap < 0 || cap > 65536 {
                    return Ok(-EINVAL);
                }
                let res = host.call_method1("getsockopt", (x as u32, y as u32))?;
                let data_obj = res.get_item(0)?;
                let errno: i64 = res.get_item(1)?.extract()?;
                if errno != 0 {
                    return Ok(-errno);
                }
                let data = data_obj.extract::<Vec<u8>>()?;
                let take = (cap as usize).min(data.len());
                if take > 0 {
                    if !contains(m, z, take as u64, 2)? {
                        return Ok(-EFAULT);
                    }
                    m.call_method1("write", (z, PyBytes::new(py, &data[..take])))?;
                }
                write_u32(m, addr, data.len() as u32)?;
                return Ok(0);
            }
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
        211 => {
            if let Some(host) = get_opt(&row, "host")? {
                return send_or_wait(a, m, explicit, fd, &row, &host, "sendmsg", args, args[2]);
            }
            if let Some(proxy) = get_opt(&row, "dns_proxy")? {
                return send_or_wait_dns(a, m, explicit, fd, &row, &proxy, "writev", args);
            }
            return Err(Unsupported::new_err(
                "sendmsg on a modeled socket requires host_network",
            ));
        }
        212 => {
            if let Some(host) = get_opt(&row, "host")? {
                return recv_or_wait(a, m, explicit, fd, &row, &host, "recvmsg", args);
            }
            return Err(Unsupported::new_err(
                "recvmsg on a modeled socket requires host_network",
            ));
        }
        _ => Err(Unsupported::new_err(format!("transport syscall {n}"))),
    }
}

fn send_or_wait(
    a: &Obj,
    m: &Obj,
    explicit: bool,
    fd: u64,
    row: &Obj,
    host: &Obj,
    op: &str,
    args: [u64; 6],
    flags: u64,
) -> PyResult<i64> {
    let attempt = send_attempt(a, m, host, op, &args)?;
    let Attempt::Done(value) = attempt;
    if value == -EAGAIN {
        let timeout = timeout_attr(host, "sndtimeout_ns")?;
        return block_socket(
            a, m, explicit, row, host, fd, op, args, POLLOUT, timeout, -EAGAIN, flags,
        );
    }
    Ok(value)
}

fn send_or_wait_dns(
    a: &Obj,
    m: &Obj,
    explicit: bool,
    fd: u64,
    row: &Obj,
    proxy: &Obj,
    op: &str,
    args: [u64; 6],
) -> PyResult<i64> {
    let attempt = dns_send_attempt(m, proxy, op, &args)?;
    let Attempt::Done(value) = attempt;
    if value == -EAGAIN {
        return block_socket(
            a, m, explicit, row, proxy, fd, op, args, POLLOUT, None, -EAGAIN, 0,
        );
    }
    Ok(value)
}

fn recv_or_wait(
    a: &Obj,
    m: &Obj,
    explicit: bool,
    fd: u64,
    row: &Obj,
    host: &Obj,
    op: &str,
    args: [u64; 6],
) -> PyResult<i64> {
    let attempt = match op {
        "recv" | "recvfrom" => recv_attempt(a, m, host, &args)?,
        "readv" => readv_attempt(a, m, host, &args)?,
        "recvmsg" => recvmsg_attempt(a, m, host, &args)?,
        _ => return Ok(-EINVAL),
    };
    let Attempt::Done(value) = attempt;
    if value == -EAGAIN {
        let ticks = timeout_attr(host, "rcvtimeout_ns")?;
        let operation_flags = if op == "recvmsg" {
            args[2]
        } else {
            args.get(3).copied().unwrap_or(0)
        };
        return block_socket(
            a,
            m,
            explicit,
            row,
            host,
            fd,
            op,
            args,
            POLLIN,
            ticks,
            -EAGAIN,
            operation_flags,
        );
    }
    Ok(value)
}

fn recv_or_wait_dns(
    a: &Obj,
    m: &Obj,
    explicit: bool,
    fd: u64,
    row: &Obj,
    proxy: &Obj,
    op: &str,
    args: [u64; 6],
) -> PyResult<i64> {
    let attempt = dns_recv_attempt(m, proxy, &args)?;
    let Attempt::Done(value) = attempt;
    if value == -EAGAIN {
        return block_socket(
            a, m, explicit, row, proxy, fd, op, args, POLLIN, None, -EAGAIN, 0,
        );
    }
    Ok(value)
}

pub fn read_row(
    a: &Obj,
    m: &Obj,
    fd: u64,
    row: &Obj,
    ptr: u64,
    size: u64,
    explicit: bool,
) -> PyResult<i64> {
    let args = [fd, ptr, size, 0, 0, 0];
    if let Some(host) = get_opt(row, "host")? {
        return recv_or_wait(a, m, explicit, fd, row, &host, "recv", args);
    }
    if let Some(proxy) = get_opt(row, "dns_proxy")? {
        return recv_or_wait_dns(a, m, explicit, fd, row, &proxy, "read", args);
    }
    Ok(-ENOTSOCK)
}

pub fn write_row(
    a: &Obj,
    m: &Obj,
    fd: u64,
    row: &Obj,
    ptr: u64,
    size: u64,
    explicit: bool,
) -> PyResult<i64> {
    let args = [fd, ptr, size, 0, 0, 0];
    if let Some(host) = get_opt(row, "host")? {
        return send_or_wait(a, m, explicit, fd, row, &host, "write", args, 0);
    }
    if let Some(proxy) = get_opt(row, "dns_proxy")? {
        return send_or_wait_dns(a, m, explicit, fd, row, &proxy, "write", args);
    }
    Ok(-ENOTSOCK)
}

pub fn readv(a: &Obj, m: &Obj, fd: u64, ptr: u64, count: u64) -> PyResult<i64> {
    let table = a.getattr("fds")?;
    let row = table.call_method1("get", (fd,))?;
    if row.is_none() || get_u64(&row, "flags", 0)? & O_PATH != 0 {
        return Ok(-EBADF);
    }
    if !row.contains("socket")? {
        return Ok(-ENOTSOCK);
    }
    let Some(host) = get_opt(&row, "host")? else {
        return Err(Unsupported::new_err(
            "readv on a modeled socket requires host_network",
        ));
    };
    let args = [fd, ptr, count, 0, 0, 0];
    recv_or_wait(a, m, false, fd, &row, &host, "readv", args)
}

pub fn writev_host(a: &Obj, m: &Obj, fd: u64, ptr: u64, count: u64) -> PyResult<Option<i64>> {
    let table = a.getattr("fds")?;
    let row = table.call_method1("get", (fd,))?;
    if row.is_none() || get_u64(&row, "flags", 0)? & O_PATH != 0 {
        return Ok(None);
    }
    if let Some(host) = get_opt(&row, "host")? {
        let args = [fd, ptr, count, 0, 0, 0];
        return send_or_wait(a, m, false, fd, &row, &host, "writev", args, 0).map(Some);
    }
    if let Some(proxy) = get_opt(&row, "dns_proxy")? {
        let args = [fd, ptr, count, 0, 0, 0];
        return send_or_wait_dns(a, m, false, fd, &row, &proxy, "writev", args).map(Some);
    }
    Ok(None)
}

#[pyfunction]
pub fn retry_io_wait(s: &Obj, task: &Obj) -> PyResult<Option<i64>> {
    let wait = task.getattr("wait")?;
    if wait.is_none() || !wait.get_item("kind")?.eq("socket")? {
        return Ok(None);
    }
    let op: String = wait.get_item("op")?.extract()?;
    let fd: u64 = wait.get_item("fd")?.extract()?;
    let host = wait.get_item("host")?;
    if host.getattr("closed")?.extract::<bool>()? {
        return Ok(Some(-EBADF));
    }
    let args_obj = wait.get_item("args")?;
    let mut args = [0u64; 6];
    for (index, item) in args_obj.try_iter()?.enumerate() {
        if index < 6 {
            args[index] = item?.extract()?;
        }
    }
    let a = s.getattr("android")?;
    let m = s.getattr("machine")?;
    let is_dns = host.hasattr("input")?;
    if is_dns {
        dns_retry(&a, &m, &host, &op, &args)
    } else {
        let _ = fd;
        host_retry(&a, &m, &host, &op, &args)
    }
}
