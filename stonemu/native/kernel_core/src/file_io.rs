//! Guest file I/O. Rust owns descriptor classification and open-description
//! offsets. Android device and Binder callbacks stay at the platform boundary.
use crate::syscall::{contains, ExecutionError, Unsupported};
use crate::{io::counter_io, vfs};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PySlice},
};
use std::collections::VecDeque;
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

#[pyfunction]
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
    if row.contains("host")? || row.contains("dns_proxy")? {
        return crate::transport::read_row(a, m, fd, &row, ptr, size, false);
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

#[pyfunction]
pub fn access(a: &Obj, path: &str, mode: u64) -> PyResult<i64> {
    if mode & !7 != 0 {
        return fail(a, 22);
    }
    let vfs = a.getattr("vfs")?;
    let file = vfs.call_method1("lookup", (path,))?;
    if file.is_none() {
        return Ok(if a.getattr("directories")?.contains(path)? {
            0
        } else {
            -2
        });
    }
    if file.call_method1("get", ("readonly", false))?.is_truthy()? && mode & 2 != 0 {
        return fail(a, 13);
    }
    Ok(0)
}

#[pyfunction]
pub fn readlink(a: &Obj, m: &Obj, path: &str, ptr: u64, size: u64) -> PyResult<i64> {
    if size == 0 {
        return fail(a, 22);
    }
    let vfs = a.getattr("vfs")?;
    let target = vfs.call_method1("readlink", (path,))?;
    if target.is_none() {
        let exists = vfs.call_method1("exists", (path,))?.is_truthy()?;
        return fail(a, if exists { 22 } else { 2 });
    }
    let target = target.extract::<String>()?;
    let data = &target.as_bytes()[..target.len().min(size as usize)];
    if !data.is_empty() && !check(m, ptr, data.len() as u64, 2)? {
        return fail(a, 14);
    }
    if !data.is_empty() {
        m.call_method1("write", (ptr, PyBytes::new(m.py(), data)))?;
    }
    Ok(data.len() as i64)
}

#[pyfunction]
pub fn write(a: &Obj, m: &Obj, fd: u64, ptr: u64, size: u64) -> PyResult<i64> {
    if size > MAX {
        return Err(ExecutionError::new_err("VFS write budget"));
    }
    if fd == 1 || fd == 2 {
        if !check(m, ptr, size, 1)? {
            return fail(a, 14);
        }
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
    if row.contains("host")? || row.contains("dns_proxy")? {
        return crate::transport::write_row(a, m, fd, &row, ptr, size, false);
    }
    if row.call_method1("get", ("socket", false))?.is_truthy()? && !row.contains("pipe")? {
        if !row.call_method1("get", ("logd", false))?.is_truthy()? {
            return fail(a, 89);
        }
        if !check(m, ptr, size, 1)? {
            return fail(a, 14);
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
        if !check(m, ptr, size, 1)? {
            return fail(a, 14);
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
            if !check(m, ptr, size, 1)? {
                return fail(a, 14);
            }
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
    if !check(m, ptr, size, 1)? {
        return fail(a, 14);
    }
    let bytes = m.call_method1("read", (ptr, size))?.extract::<Vec<u8>>()?;
    let result = vfs::write_file(&a.getattr("vfs")?, &row, &PyBytes::new(m.py(), &bytes))?;
    if result < 0 {
        return fail(a, -result);
    }
    Ok(result)
}

#[pyfunction]
pub fn pwrite(a: &Obj, m: &Obj, fd: u64, ptr: u64, size: u64, offset: u64) -> PyResult<i64> {
    if size > MAX {
        return Err(ExecutionError::new_err("VFS write budget"));
    }
    let row = a.getattr("fds")?.call_method1("get", (fd,))?;
    if row.is_none() {
        return fail(a, 9);
    }
    let flags = row.call_method1("get", ("flags", 0))?.extract::<u64>()?;
    if flags & O_PATH != 0 {
        return fail(a, 9);
    }
    if row.contains("binder")?
        || row.contains("epoll")?
        || row.contains("pipe")?
        || row.contains("eventfd")?
        || row.contains("host")?
        || row.contains("dns_proxy")?
        || row.call_method1("get", ("socket", false))?.is_truthy()?
    {
        return fail(a, 29);
    }
    if row.call_method1("get", ("directory", false))?.is_truthy()? {
        return fail(a, 21);
    }
    let file = row.get_item("file")?;
    if file.call_method1("get", ("device",))?.is_truthy()? {
        return fail(a, 29);
    }
    if flags & 3 == 0 {
        return fail(a, 9);
    }
    if offset > i64::MAX as u64 {
        return fail(a, 22);
    }
    if !check(m, ptr, size, 1)? {
        return fail(a, 14);
    }
    if size == 0 {
        return Ok(0);
    }
    let data = m.call_method1("read", (ptr, size))?.extract::<Vec<u8>>()?;
    let old_position = row.get_item("position")?.extract::<u64>()?;
    row.set_item("position", offset)?;
    row.set_item("flags", flags & !0x400)?;
    let result = vfs::write_file(&a.getattr("vfs")?, &row, &PyBytes::new(m.py(), &data));
    row.set_item("position", old_position)?;
    row.set_item("flags", flags)?;
    result
}

#[pyfunction]
pub fn memfd_create(a: &Obj, m: &Obj, name_ptr: u64, flags: u64) -> PyResult<i64> {
    if flags & !3 != 0 {
        return Ok(-22);
    }
    if !check(m, name_ptr, 1, 1)? {
        return Ok(-14);
    }
    let raw = m
        .call_method1("strn", (name_ptr, 4096))?
        .extract::<Vec<u8>>()?;
    if raw.len() >= 4096 || raw.len() > 249 {
        return Ok(-22);
    }
    let name = String::from_utf8_lossy(&raw).into_owned();
    let py = m.py();
    let inode: u64 = a.getattr("_next_memfd_inode")?.extract()?;
    a.setattr("_next_memfd_inode", inode + 1)?;
    let file = PyDict::new(py);
    file.set_item(
        "content",
        py.import("builtins")?.getattr("bytearray")?.call0()?,
    )?;
    file.set_item(
        "mtime",
        a.getattr("now")?.extract::<u128>()? / 1_000_000_000,
    )?;
    file.set_item("mode", 0o100777u32)?;
    file.set_item("inode", inode)?;
    let uid: u64 = a.getattr("uid")?.extract()?;
    file.set_item("uid", uid)?;
    file.set_item("gid", uid)?;
    file.set_item("rdev", 0u64)?;
    file.set_item("memfd", true)?;
    file.set_item("seals", 0u32)?;
    file.set_item("allow_seals", flags & 2 != 0)?;
    let path = format!("/memfd:{name} (deleted)");
    let fd: i64 = a
        .call_method1("_store_open_file", (path, file, 2u64))?
        .extract()?;
    if flags & 1 != 0 {
        a.getattr("fds")?
            .call_method1("set_flags", (fd as u64, 1u8))?;
    }
    let fields = PyDict::new(py);
    fields.set_item("fd", fd)?;
    fields.set_item("name", name)?;
    fields.set_item("flags", flags)?;
    fields.set_item("seals_allowed", flags & 2 != 0)?;
    m.call_method("substitute", ("memfd-create",), Some(&fields))?;
    Ok(fd)
}

fn statx_encode(meta: &StatMeta) -> [u8; 256] {
    let mut data = [0u8; 256];
    data[0..4].copy_from_slice(&0x7ffu32.to_le_bytes());
    data[4..8].copy_from_slice(&4096u32.to_le_bytes());
    data[16..20].copy_from_slice(&meta.nlink.to_le_bytes());
    data[20..24].copy_from_slice(&meta.uid.to_le_bytes());
    data[24..28].copy_from_slice(&meta.gid.to_le_bytes());
    data[28..30].copy_from_slice(&(meta.mode as u16).to_le_bytes());
    data[32..40].copy_from_slice(&meta.inode.to_le_bytes());
    data[40..48].copy_from_slice(&meta.size.to_le_bytes());
    data[48..56].copy_from_slice(&meta.size.saturating_add(511).div_euclid(512).to_le_bytes());
    for offset in [64usize, 96, 112] {
        data[offset..offset + 8].copy_from_slice(&meta.mtime.to_le_bytes());
    }
    let major = ((meta.rdev >> 8) & 0xfff) as u32;
    let minor = ((meta.rdev & 0xff) | ((meta.rdev >> 12) & 0xfff00)) as u32;
    data[128..132].copy_from_slice(&major.to_le_bytes());
    data[132..136].copy_from_slice(&minor.to_le_bytes());
    data[144..152].copy_from_slice(&1u64.to_le_bytes());
    data
}

struct StatMeta {
    inode: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    rdev: u64,
    size: u64,
    mtime: i64,
}

fn file_stat_meta(file: &Obj, fallback_inode: u64, fallback_uid: u64) -> PyResult<StatMeta> {
    let inode = file
        .call_method1("get", ("inode", fallback_inode))?
        .extract::<u64>()?;
    let mode = file.call_method1("get", ("mode", 0))?.extract::<u32>()?;
    let uid = file
        .call_method1("get", ("uid", fallback_uid))?
        .extract::<u64>()? as u32;
    let gid = file
        .call_method1("get", ("gid", fallback_uid))?
        .extract::<u64>()? as u32;
    let rdev = file.call_method1("get", ("rdev", 0))?.extract::<u64>()?;
    let size = file.get_item("content")?.len()? as u64;
    let mtime = file.call_method1("get", ("mtime", 0))?.extract::<i64>()?;
    Ok(StatMeta {
        inode,
        mode,
        uid,
        gid,
        nlink: 1,
        rdev,
        size,
        mtime,
    })
}

#[pyfunction]
pub fn statx(
    a: &Obj,
    m: &Obj,
    dirfd: u64,
    path_ptr: u64,
    flags: u64,
    _request_mask: u64,
    out_ptr: u64,
) -> PyResult<i64> {
    const AT_EMPTY_PATH: u64 = 0x1000;
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const ALLOWED: u64 = 0x100 | 0x800 | 0x1000 | 0x2000 | 0x4000;
    if flags & !ALLOWED != 0 {
        return Ok(-22);
    }
    let py = m.py();
    let dirfd_signed = dirfd as i32;
    let raw = match m.call_method1("strn", (path_ptr, 4096)) {
        Err(_) => return Ok(-14),
        Ok(value) => value.extract::<Vec<u8>>()?,
    };
    if raw.len() >= 4096 {
        return Ok(-36);
    }
    let meta: StatMeta;
    if raw.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Ok(-2);
        }
        if dirfd_signed < 0 {
            return Ok(-9);
        }
        let row = a.getattr("fds")?.call_method1("get", (dirfd as u32,))?;
        if row.is_none() {
            return Ok(-9);
        }
        if row.call_method1("get", ("flags", 0))?.extract::<u64>()? & O_PATH != 0
            && !row.contains("file")?
        {
            return Ok(-9);
        }
        meta = file_stat_meta(&row.get_item("file")?, 0, a.getattr("uid")?.extract()?)?;
    } else {
        let text = match String::from_utf8(raw) {
            Ok(value) => value,
            Err(_) => return Ok(-14),
        };
        let normalized: String;
        if text.starts_with('/') {
            normalized = match a.call_method1("_vfs_path", (m, path_ptr)) {
                Err(error) if error.is_instance_of::<ExecutionError>(py) => return Ok(-14),
                Err(error) => return Err(error),
                Ok(value) => value.extract()?,
            };
        } else {
            let base = if dirfd_signed == -100 {
                "/".to_owned()
            } else if dirfd_signed < 0 {
                return Ok(-9);
            } else {
                let row = a.getattr("fds")?.call_method1("get", (dirfd as u32,))?;
                if row.is_none() {
                    return Ok(-9);
                }
                if !row.call_method1("get", ("directory", false))?.is_truthy()? {
                    let mode = row
                        .get_item("file")?
                        .call_method1("get", ("mode", 0))?
                        .extract::<u32>()?;
                    if mode & 0o170000 != 0o040000 {
                        return Ok(-20);
                    }
                }
                row.get_item("path")?.extract::<String>()?
            };
            let joined = format!("{}/{}", base.trim_end_matches('/'), text);
            normalized = py
                .import("posixpath")?
                .call_method1("normpath", (joined,))?
                .extract()?;
            if !normalized.starts_with('/') {
                return Ok(-14);
            }
        }
        let vfs = a.getattr("vfs")?;
        if flags & AT_SYMLINK_NOFOLLOW != 0 {
            let target = vfs.call_method1("readlink", (&normalized,))?;
            if !target.is_none() {
                let target = target.extract::<String>()?;
                meta = StatMeta {
                    inode: a
                        .getattr("inodes")?
                        .call_method1("get", (&normalized, 0))?
                        .extract()?,
                    mode: 0o120777,
                    uid: a.getattr("uid")?.extract::<u32>()?,
                    gid: a.getattr("uid")?.extract::<u32>()?,
                    nlink: 1,
                    rdev: 0,
                    size: target.len() as u64,
                    mtime: (a.getattr("now")?.extract::<u64>()? / 1_000_000_000) as i64,
                };
                let data = statx_encode(&meta);
                if !check(m, out_ptr, 256, 2)? {
                    return Ok(-14);
                }
                m.call_method1("write", (out_ptr, PyBytes::new(py, &data)))?;
                return Ok(0);
            }
        }
        if a.getattr("directories")?.contains(&normalized)? {
            meta = StatMeta {
                inode: a
                    .getattr("inodes")?
                    .call_method1("get", (&normalized, 0))?
                    .extract()?,
                mode: 0o040755,
                uid: a.getattr("uid")?.extract::<u32>()?,
                gid: a.getattr("uid")?.extract::<u32>()?,
                nlink: 2,
                rdev: 0,
                size: 0,
                mtime: (a.getattr("now")?.extract::<u64>()? / 1_000_000_000) as i64,
            };
        } else {
            let file = vfs.call_method1("lookup", (&normalized,))?;
            if file.is_none() {
                return Ok(-2);
            }
            meta = file_stat_meta(
                &file,
                a.getattr("inodes")?
                    .call_method1("get", (&normalized, 0))?
                    .extract()?,
                a.getattr("uid")?.extract()?,
            )?;
        }
    }
    if !check(m, out_ptr, 256, 2)? {
        return Ok(-14);
    }
    let data = statx_encode(&meta);
    m.call_method1("write", (out_ptr, PyBytes::new(py, &data)))?;
    let fields = PyDict::new(py);
    fields.set_item("flags", flags)?;
    fields.set_item("inode", meta.inode)?;
    fields.set_item("mode", meta.mode)?;
    m.call_method("substitute", ("statx",), Some(&fields))?;
    Ok(0)
}

#[pyfunction]
pub fn close_range(a: &Obj, _m: &Obj, first: u64, last: u64, flags: u64) -> PyResult<i64> {
    if flags & !0x6 != 0 || first > last {
        return Ok(-22);
    }
    let table = a.getattr("fds")?;
    let keys = table.call_method0("keys")?.extract::<Vec<u64>>()?;
    for fd in keys {
        let value = fd as u32;
        if value < first as u32 || value > last as u32 {
            continue;
        }
        if flags & 4 != 0 {
            table.call_method1("set_flags", (fd, 1u8))?;
        } else {
            close(a, fd)?;
        }
    }
    Ok(0)
}

const O_CREAT: u64 = 0x40;
const O_EXCL: u64 = 0x80;
const O_TRUNC: u64 = 0x200;
const O_DIRECTORY: u64 = 0x4000;
const O_NOFOLLOW: u64 = 0x20000;

#[pyfunction]
pub fn open(a: &Obj, m: &Obj, path: &Obj, flags: u64) -> PyResult<i64> {
    let allowed = 3
        | O_CREAT
        | O_EXCL
        | O_TRUNC
        | O_DIRECTORY
        | O_NOFOLLOW
        | O_PATH
        | 0x8000
        | 0x800
        | 0x80000
        | 0x400
        | 0x2000;
    if flags & !allowed != 0 || flags & 3 == 3 {
        return Err(Unsupported::new_err(format!("VFS open flags {flags:#x}")));
    }
    let path = path.extract::<String>()?;
    let kw = PyDict::new(m.py());
    kw.set_item("path", &path)?;
    a.call_method("_sync_file_mmaps", (), Some(&kw))?;
    if flags & O_PATH != 0 {
        return a
            .call_method1("_open_path_descriptor", (&path, flags))?
            .extract();
    }
    let vfs = a.getattr("vfs")?;
    if flags & O_NOFOLLOW != 0 && !vfs.call_method1("readlink", (&path,))?.is_none() {
        return fail(a, 40);
    }
    let dirs = a.getattr("directories")?;
    let is_dir = dirs.contains(&path)?;
    if flags & O_DIRECTORY != 0 || is_dir {
        if flags & O_DIRECTORY != 0 && flags & (O_CREAT | O_EXCL | O_TRUNC | 0x400) != 0 {
            return fail(a, 22);
        }
        if flags & 3 != 0 {
            return fail(a, 21);
        }
        if !is_dir {
            return fail(
                a,
                if vfs.call_method1("is_file", (&path,))?.is_truthy()? {
                    20
                } else {
                    2
                },
            );
        }
        if flags & O_DIRECTORY == 0 && flags & (O_CREAT | O_EXCL | O_TRUNC | 0x400) != 0 {
            return fail(a, 21);
        }
        let pseudo = PyDict::new(m.py());
        pseudo.set_item("content", PyBytes::new(m.py(), b""))?;
        pseudo.set_item(
            "mtime",
            a.getattr("now")?.extract::<u128>()? / 1_000_000_000,
        )?;
        pseudo.set_item("mode", 0o040755u32)?;
        pseudo.set_item(
            "inode",
            a.getattr("inodes")?.call_method1("get", (&path, 0))?,
        )?;
        let kw = PyDict::new(m.py());
        kw.set_item("directory", true)?;
        return a
            .call_method("_store_open_file", (&path, pseudo, flags), Some(&kw))?
            .extract();
    }
    let files = a.getattr("files")?;
    let mut file = vfs.call_method1("lookup", (&path,))?;
    if file.is_none() {
        if flags & O_CREAT == 0 {
            return fail(a, 2);
        }
        if vfs.call_method1("protected", (&path,))?.is_truthy()? {
            return fail(a, 30);
        }
        let parent = path
            .rsplit_once('/')
            .map(|(p, _)| if p.is_empty() { "/" } else { p })
            .unwrap_or("");
        if !dirs.contains(parent)? {
            return fail(a, 2);
        }
        let item = PyDict::new(m.py());
        let bytearray = m.py().import("builtins")?.getattr("bytearray")?.call0()?;
        item.set_item("content", bytearray)?;
        item.set_item(
            "mtime",
            a.getattr("now")?.extract::<u128>()? / 1_000_000_000,
        )?;
        item.set_item("mode", 0o100600u32)?;
        item.set_item(
            "inode",
            a.getattr("inodes")?.call_method1("get", (&path, 0))?,
        )?;
        files.set_item(&path, &item)?;
        file = item.into_any();
    } else if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
        return fail(a, 17);
    }
    if file.call_method1("get", ("socket",))?.is_truthy()? {
        return fail(a, 6);
    }
    if file.call_method1("get", ("readonly", false))?.is_truthy()? && flags & (3 | O_TRUNC) != 0 {
        return fail(a, 13);
    }
    if flags & O_TRUNC != 0
        && flags & 3 != 0
        && !file.call_method1("get", ("device", false))?.is_truthy()?
    {
        m.py()
            .import("stonemu.android.memory")?
            .call_method1("trim_cache", (file.clone(), 0))?;
        file.set_item(
            "content",
            m.py().import("builtins")?.getattr("bytearray")?.call0()?,
        )?;
    }
    a.call_method1("_store_open_file", (&path, file, flags))?
        .extract()
}

#[pyfunction]
pub fn close(a: &Obj, fd: u64) -> PyResult<i64> {
    let table = a.getattr("fds")?;
    let record = table.call_method1("get", (fd,))?;
    if record.is_none() {
        return fail(a, 9);
    }
    let kw = PyDict::new(a.py());
    kw.set_item("fd", fd)?;
    a.call_method("_sync_file_mmaps", (), Some(&kw))?;
    table.call_method1("__delitem__", (fd,))?;
    let aliased = table.call_method1("has_alias", (&record,))?.is_truthy()?;
    if record.contains("binder")? && !aliased {
        record.get_item("binder")?.call_method0("close")?;
    }
    if (record.contains("pipe")?
        || record.contains("eventfd")?
        || record.contains("host")?
        || record.contains("dns_proxy")?)
        && !aliased
    {
        let domain = a.getattr("binder_domain")?;
        if !domain.is_none() && domain.getattr("shared_files")?.is_truthy()? {
            let lock = domain.call_method0("lock")?;
            lock.call_method0("__enter__")?;
            let release = domain.call_method1("release_open_file", (&record,));
            let exit = lock.call_method1("__exit__", (a.py().None(), a.py().None(), a.py().None()));
            release?;
            exit?;
        } else {
            record.set_item("poll_closed", true)?;
            if record.contains("host")? {
                record.get_item("host")?.call_method0("close")?;
            } else if record.contains("dns_proxy")? {
                record.get_item("dns_proxy")?.call_method0("close")?;
            } else if record.call_method1("get", ("duplex", false))?.is_truthy()? {
                record.get_item("pipe")?.setattr("read_closed", true)?;
                record
                    .get_item("write_pipe")?
                    .setattr("write_closed", true)?;
            } else if record.contains("pipe")? {
                let field = if record.get_item("read")?.is_truthy()? {
                    "read_closed"
                } else {
                    "write_closed"
                };
                record.get_item("pipe")?.setattr(field, true)?;
            }
        }
    }
    Ok(0)
}

#[pyfunction]
pub fn getdents(a: &Obj, m: &Obj, fd: u64, ptr: u64, size: u64) -> PyResult<i64> {
    if size > MAX {
        return Err(ExecutionError::new_err("getdents64 size budget"));
    }
    let table = a.getattr("fds")?;
    let row = table.call_method1("get", (fd,))?;
    if row.is_none() {
        return fail(a, 9);
    }
    let flags = row.call_method1("get", ("flags", 0))?.extract::<u64>()?;
    if flags & O_PATH != 0 {
        return fail(a, 9);
    }
    if !row.call_method1("get", ("directory", false))?.is_truthy()? {
        return fail(a, 20);
    }
    let path = row.get_item("path")?.extract::<String>()?;
    let vfs = a.getattr("vfs")?;
    let files = a.getattr("files")?;
    let children = vfs.call_method1("list_children", (&path,))?;
    let resolver = vfs.getattr("resolver")?;
    let devices = if resolver.is_none() {
        None
    } else {
        Some(resolver.getattr("devices")?)
    };
    let start = row
        .call_method1("get", ("dir_index", 0))?
        .extract::<usize>()?;
    let mut entries = Vec::new();
    entries.push((".".to_owned(), 4u8));
    entries.push(("..".to_owned(), 4u8));
    for child in children.try_iter()? {
        let child = child?;
        let name = child.get_item(0)?.extract::<String>()?;
        let is_dir = child.get_item(1)?.is_truthy()?;
        let full = if path == "/" {
            format!("/{name}")
        } else {
            format!("{path}/{name}")
        };
        let kind = if !vfs.call_method1("readlink", (&full,))?.is_none() {
            10
        } else if devices.as_ref().is_some_and(|value| {
            value.contains(&full).unwrap_or(false) && !files.contains(&full).unwrap_or(false)
        }) {
            2
        } else if is_dir {
            4
        } else {
            8
        };
        entries.push((name, kind));
    }
    if start >= entries.len() {
        return Ok(0);
    }
    let mut output = Vec::new();
    for (index, (name, kind)) in entries.iter().enumerate().skip(start) {
        let mut encoded = name.as_bytes().to_vec();
        encoded.push(0);
        let reclen = (19 + encoded.len() + 7) & !7;
        if output.len() + reclen > size as usize {
            if output.is_empty() {
                return fail(a, 22);
            }
            break;
        }
        output.extend_from_slice(&(0x1000u64 + index as u64).to_le_bytes());
        output.extend_from_slice(&((index as i64 + 1).to_le_bytes()));
        output.extend_from_slice(&(reclen as u16).to_le_bytes());
        output.push(*kind);
        output.extend_from_slice(&encoded);
        output.resize(output.len() + reclen - 19 - encoded.len(), 0);
        row.set_item("dir_index", index + 1)?;
    }
    m.call_method1("write", (ptr, PyBytes::new(m.py(), &output)))?;
    Ok(output.len() as i64)
}

fn encode_stat_values(
    inode: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    rdev: u64,
    size: u64,
    mtime: i64,
) -> [u8; 128] {
    let mut data = [0u8; 128];
    data[8..16].copy_from_slice(&inode.to_le_bytes());
    data[16..20].copy_from_slice(&mode.to_le_bytes());
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[24..28].copy_from_slice(&uid.to_le_bytes());
    data[28..32].copy_from_slice(&gid.to_le_bytes());
    data[32..40].copy_from_slice(&rdev.to_le_bytes());
    data[48..56].copy_from_slice(&size.to_le_bytes());
    data[56..60].copy_from_slice(&4096u32.to_le_bytes());
    data[64..72].copy_from_slice(&size.saturating_add(511).div_euclid(512).to_le_bytes());
    for offset in [72usize, 88, 104] {
        data[offset..offset + 8].copy_from_slice(&mtime.to_le_bytes());
    }
    data
}

fn encode_stat(file: &Obj, fallback_inode: u64, fallback_uid: u64) -> PyResult<[u8; 128]> {
    let inode = file
        .call_method1("get", ("inode", fallback_inode))?
        .extract::<u64>()?;
    let mode = file.call_method1("get", ("mode", 0))?.extract::<u32>()?;
    let uid = file
        .call_method1("get", ("uid", fallback_uid))?
        .extract::<u64>()? as u32;
    let gid = file
        .call_method1("get", ("gid", fallback_uid))?
        .extract::<u64>()? as u32;
    let rdev = file.call_method1("get", ("rdev", 0))?.extract::<u64>()?;
    let size = file.get_item("content")?.len()? as u64;
    let mtime = file.call_method1("get", ("mtime", 0))?.extract::<i64>()?;
    Ok(encode_stat_values(inode, mode, uid, gid, rdev, size, mtime))
}

fn write_stat(a: &Obj, m: &Obj, ptr: u64, data: &[u8; 128]) -> PyResult<i64> {
    if !check(m, ptr, 128, 2)? {
        return fail(a, 14);
    }
    m.call_method1("write", (ptr, PyBytes::new(m.py(), data)))?;
    Ok(0)
}

#[pyfunction]
pub fn fstat(a: &Obj, m: &Obj, fd: u64, ptr: u64) -> PyResult<i64> {
    let table = a.getattr("fds")?;
    let row = table.call_method1("get", (fd,))?;
    if row.is_none() {
        return fail(a, 9);
    }
    let data = encode_stat(
        &row.get_item("file")?,
        0,
        a.getattr("uid")?.extract::<u64>()?,
    )?;
    write_stat(a, m, ptr, &data)
}

#[pyfunction]
pub fn stat_path(a: &Obj, m: &Obj, path: &str, ptr: u64, nofollow: bool) -> PyResult<i64> {
    let vfs = a.getattr("vfs")?;
    let inode = a
        .getattr("inodes")?
        .call_method1("get", (path, 0))?
        .extract::<u64>()?;
    let uid = a.getattr("uid")?.extract::<u64>()?;
    if nofollow {
        let target = vfs.call_method1("readlink", (path,))?;
        if !target.is_none() {
            let target = target.extract::<String>()?;
            let data = encode_stat_values(
                inode,
                0o120777,
                uid as u32,
                uid as u32,
                0,
                target.len() as u64,
                (a.getattr("now")?.extract::<u64>()? / 1_000_000_000) as i64,
            );
            return write_stat(a, m, ptr, &data);
        }
    }
    if a.getattr("directories")?.contains(path)? {
        let data = encode_stat_values(
            inode,
            0o040755,
            uid as u32,
            uid as u32,
            0,
            0,
            (a.getattr("now")?.extract::<u64>()? / 1_000_000_000) as i64,
        );
        return write_stat(a, m, ptr, &data);
    }
    let file = vfs.call_method1("lookup", (path,))?;
    if file.is_none() {
        return fail(a, 2);
    }
    let data = encode_stat(&file, inode, uid)?;
    write_stat(a, m, ptr, &data)
}

fn parent(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some(("", _)) => "/",
        Some((parent, _)) => parent,
        None => "/",
    }
}

fn filesystem_magic(name: &str) -> PyResult<u32> {
    Ok(match name {
        "ramfs" => 0x8584_58f6,
        "tmpfs" => 0x0102_1994,
        "proc" => 0x0000_9fa0,
        "sysfs" => 0x6265_6572,
        "ext4" => 0x0000_ef53,
        "erofs" => 0xe0f5_e1e2,
        "selinuxfs" => 0xf97c_ff8c,
        "pipefs" => 0x5049_5045,
        "sockfs" => 0x534f_434b,
        _ => return Err(Unsupported::new_err(format!("guest filesystem {name:?}"))),
    })
}

fn path_filesystem_magic(vfs: &Obj, path: &str) -> PyResult<u32> {
    let mounts = vfs.getattr("mounts")?;
    let mut current = path;
    loop {
        if mounts.contains(current)? {
            let name = mounts.get_item(current)?.extract::<String>()?;
            return filesystem_magic(&name);
        }
        if current == "/" {
            return Err(Unsupported::new_err("guest VFS is missing the root mount"));
        }
        current = parent(current);
    }
}

fn record_filesystem_magic(vfs: &Obj, record: &Obj) -> PyResult<u32> {
    if record.contains("pipe")? {
        return filesystem_magic("pipefs");
    }
    if record.call_method1("get", ("socket",))?.is_truthy()? {
        return filesystem_magic("sockfs");
    }
    path_filesystem_magic(vfs, &record.get_item("path")?.extract::<String>()?)
}

fn write_statfs(a: &Obj, m: &Obj, ptr: u64, magic: u32) -> PyResult<i64> {
    if !check(m, ptr, 120, 2)? {
        return fail(a, 14);
    }
    let mut data = [0u8; 120];
    data[0..8].copy_from_slice(&u64::from(magic).to_le_bytes());
    data[8..16].copy_from_slice(&4096u64.to_le_bytes());
    data[64..72].copy_from_slice(&255u64.to_le_bytes());
    data[72..80].copy_from_slice(&4096u64.to_le_bytes());
    data[80..88].copy_from_slice(&0x20u64.to_le_bytes());
    m.call_method1("write", (ptr, PyBytes::new(m.py(), &data)))?;
    Ok(0)
}

#[pyfunction]
pub fn fstatfs(a: &Obj, m: &Obj, fd: u64, ptr: u64) -> PyResult<i64> {
    let row = a
        .getattr("fds")?
        .call_method1("get", ((fd & 0xffff_ffff),))?;
    if row.is_none() {
        return fail(a, 9);
    }
    let vfs = a.getattr("vfs")?;
    write_statfs(a, m, ptr, record_filesystem_magic(&vfs, &row)?)
}

#[pyfunction]
pub fn statfs(a: &Obj, m: &Obj, pathname: u64, ptr: u64) -> PyResult<i64> {
    let raw = match m.call_method1("strn", (pathname, 4096)) {
        Err(error) if error.is_instance_of::<ExecutionError>(m.py()) => return fail(a, 14),
        result => result?,
    };
    let raw = raw.extract::<Vec<u8>>()?;
    if raw.len() == 4096 {
        return fail(a, 36);
    }
    if raw.is_empty() {
        return fail(a, 2);
    }
    let Ok(text) = String::from_utf8(raw) else {
        return fail(a, 2);
    };
    let mut components = VecDeque::<String>::new();
    components.extend(text.split('/').map(str::to_owned));
    let vfs = a.getattr("vfs")?;
    let resolver = vfs.getattr("resolver")?;
    let mut current = "/".to_owned();
    let mut links = 0u32;
    while let Some(part) = components.pop_front() {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            current = parent(&current).to_owned();
            continue;
        }
        if part.len() > 255 {
            return fail(a, 36);
        }
        let path = if current == "/" {
            format!("/{part}")
        } else {
            format!("{current}/{part}")
        };
        let target = vfs.call_method1("readlink", (&path,))?;
        if !target.is_none() {
            if components.is_empty() && !resolver.is_none() && resolver.is_truthy()? {
                let record = resolver.getattr("proc")?.call_method1("fd", (&path,))?;
                if !record.is_none() {
                    return write_statfs(a, m, ptr, record_filesystem_magic(&vfs, &record)?);
                }
            }
            links += 1;
            if links > 40 {
                return fail(a, 40);
            }
            let target = target.extract::<String>()?;
            if target.starts_with('/') {
                current = "/".to_owned();
            }
            for component in target.split('/').rev() {
                components.push_front(component.to_owned());
            }
            continue;
        }
        if !vfs.call_method1("is_dir", (&path,))?.is_truthy()? {
            if !vfs.call_method1("is_file", (&path,))?.is_truthy()? {
                return fail(a, 2);
            }
            if !components.is_empty() {
                return fail(a, 20);
            }
        }
        current = path;
    }
    write_statfs(a, m, ptr, path_filesystem_magic(&vfs, &current)?)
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
        let result = close(a, low)?;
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
