//! Linux arm64 register ABI. Both SVC and bionic's variadic syscall import
//! use this table. Platform adapters only see already-decoded parameters.
use crate::{file_io, vfs, wait};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict},
};
use std::{collections::BTreeMap, sync::Mutex};

pyo3::import_exception!(stonemu.errors, Unsupported);
pyo3::import_exception!(stonemu.errors, ExecutionError);

type Object<'p> = Bound<'p, PyAny>;
type ResultCode = PyResult<i64>;
const O_PATH: u64 = 0x200000;
const AT_FDCWD: u32 = 0xffffff9c;

#[derive(Default)]
#[pyclass(module = "stonemu.kernel._kernel")]
pub struct Kernel {
    calls: Mutex<BTreeMap<u64, u64>>,
}

#[pymethods]
impl Kernel {
    #[new]
    fn new() -> Self {
        Self::default()
    }
    fn stats(&self) -> BTreeMap<u64, u64> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn __deepcopy__(&self, _memo: &Object) -> Self {
        Self {
            calls: Mutex::new(self.stats()),
        }
    }

    fn syscall(&self, android: &Object, m: &Object, number: u64, explicit: bool) -> ResultCode {
        // Do not retain locks over a Binder callback or nested guest execution.
        *self
            .calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(number)
            .or_default() += 1;
        let mut args = [0u64; 6];
        for (i, slot) in args.iter_mut().enumerate() {
            *slot = m
                .call_method1("reg", (i + usize::from(explicit),))?
                .extract()?;
        }
        let meta = PyDict::new(m.py());
        meta.set_item("number", number)?;
        meta.set_item(
            "args",
            args[..4]
                .iter()
                .map(|n| format!("{n:#x}"))
                .collect::<Vec<_>>(),
        )?;
        m.call_method("substitute", ("syscall",), Some(&meta))?;
        let result = dispatch(android, m, number, args, explicit)?;
        if matches!(number, 129 | 130 | 131 | 132 | 134 | 135 | 138 | 240) {
            let scheduler = android.getattr("scheduler")?;
            if !scheduler.is_none()
                && scheduler.getattr("action")?.is_none()
                && crate::signal::has_deliverable(&scheduler, android, m)?
            {
                m.getattr("backend")?.call_method0("emu_stop")?;
            }
        }
        if explicit && result < 0 {
            return android.call_method1("error", (-result,))?.extract();
        }
        Ok(result)
    }
}

pub(crate) fn contains(m: &Object, address: u64, size: u64, prot: u32) -> PyResult<bool> {
    m.call_method1("contains", (address, size, prot))?
        .is_truthy()
}

// Some Android libc/device adapters report -1 and write thread-local errno.
pub(crate) fn libc(a: &Object, value: Object) -> ResultCode {
    let result = value.extract::<i64>()?;
    if result != -1 {
        return Ok(result);
    }
    let data = a
        .getattr("m")?
        .call_method1("read", (a.getattr("errno")?, 4))?
        .extract::<[u8; 4]>()?;
    Ok(-i64::from(i32::from_le_bytes(data)))
}

fn dispatch(a: &Object, m: &Object, n: u64, args: [u64; 6], explicit: bool) -> ResultCode {
    let py = m.py();
    let [x, y, z, w, _, _] = args;
    let scheduler = a.getattr("scheduler")?;
    let scheduled = !scheduler.is_none();
    let fds = a.getattr("fds")?;
    match n {
        17 => {
            if y < 2 {
                return Ok(-34);
            }
            if !contains(m, x, 2, 2)? {
                return Ok(-14);
            }
            m.call_method1("write", (x, PyBytes::new(py, b"/\0")))?;
            Ok(2)
        }
        19..=22 | 72 | 73 => crate::io::poll_syscall(a, m, n, args, explicit),
        23 => file_io::duplicate(a, m, x, 10, false, false),
        24 => {
            if !fds.contains(x)? {
                return Ok(-9);
            }
            if z & !0x80000 != 0 {
                Ok(-22)
            } else {
                file_io::duplicate(a, m, x, y, true, z != 0)
            }
        }
        25 => fcntl(a, m, &fds, x, y, z),
        29 => {
            let record = fds.call_method1("get", (x,))?;
            if record.is_none()
                || record.call_method1("get", ("flags", 0))?.extract::<u64>()? & O_PATH != 0
            {
                return Ok(-9);
            }
            if record.contains("binder")? {
                let nonblocking = record.get_item("flags")?.extract::<u64>()? & 0x800 != 0;
                return crate::binder::ioctl(
                    &record.get_item("binder")?,
                    m,
                    y as u32,
                    z,
                    explicit,
                    nonblocking,
                );
            }
            let file = record.get_item("file")?;
            if !file.contains("ashmem")? {
                return Ok(-25);
            }
            crate::ashmem::ioctl(m, &file.get_item("ashmem")?, y as u32, z)
        }
        32 => {
            if !fds.contains(x)?
                || fds.get_item(x)?.get_item("flags")?.extract::<u64>()? & O_PATH != 0
            {
                return Ok(-9);
            }
            if !matches!(y & !4, 1 | 2 | 8) {
                return Ok(-22);
            }
            report(m, "flock", &[("fd", x), ("operation", y), ("result", 0)])?;
            Ok(0)
        }
        34 | 35 | 38 | 48 | 53 | 56 | 78 | 79 => path_call(a, m, n, args),
        43 => file_io::statfs(a, m, x, y),
        44 => file_io::fstatfs(a, m, x, y),
        46 => vfs::truncate(&a.getattr("vfs")?, &fds.call_method1("get", (x,))?, y),
        52 => fchmod(m, &fds, x, y),
        57 => file_io::close(a, x),
        59 | 198..=212 | 242 => crate::transport::dispatch(a, m, n, args, explicit),
        61 => file_io::getdents(a, m, x, y, z),
        62 => fds.call_method1("seek", (x, y, z))?.extract(),
        63 => file_io::read(a, m, x, y, z),
        64 => file_io::write(a, m, x, y, z),
        65 => crate::transport::readv(a, m, x, y, z),
        66 => crate::process::writev(a, m, x, y, z),
        68 => file_io::pwrite(a, m, x, y, z, w),
        67 => {
            if !fds.contains(x)? {
                return Ok(-9);
            }
            let record = fds.get_item(x)?;
            let flags = record.get_item("flags")?.extract::<u64>()?;
            if flags & O_PATH != 0 || flags & 3 == 1 {
                return Ok(-9);
            }
            if record.contains("pipe")?
                || record.contains("eventfd")?
                || record.contains("epoll")?
                || !record.contains("file")?
            {
                return Ok(-29);
            }
            if w > i64::MAX as u64 || z > 16 << 20 {
                return Ok(-22);
            }
            let data = vfs::read_file(&record.get_item("file")?, w as usize, z as usize)?;
            m.call_method1("write", (y, &data))?;
            Ok(data.len()? as i64)
        }
        80 => file_io::fstat(a, m, x, y),
        82 | 83 => {
            if !fds.contains(x)? {
                return Ok(-9);
            }
            let record = fds.get_item(x)?;
            if record.call_method1("get", ("flags", 0))?.extract::<u64>()? & O_PATH != 0 {
                return Ok(-9);
            }
            let mode = record
                .get_item("file")?
                .call_method1("get", ("mode", 0))?
                .extract::<u32>()?;
            if !matches!(mode & 0o170000, 0o100000 | 0o040000) {
                return Ok(-22);
            }
            let opts = PyDict::new(py);
            opts.set_item("fd", x)?;
            a.call_method("_sync_file_mmaps", (), Some(&opts))?;
            Ok(0)
        }
        93 if scheduled => crate::context::finish_turn(&scheduler, m, Some(x & 255)),
        94 if scheduled => Err(ExecutionError::new_err(format!(
            "guest process exited with status {}",
            x & 255
        ))),
        96 if scheduled => {
            scheduler.getattr("current")?.setattr("clear_tid", x)?;
            a.getattr("_active_tid")?.extract()
        }
        98 if scheduled => futex(&scheduler, m, args, explicit),
        98 => match y & 127 {
            1 => Ok(0),
            0 => {
                let current = m.call_method1("read", (x, 4))?.extract::<[u8; 4]>()?;
                if u32::from_le_bytes(current) != z as u32 {
                    return Ok(-11);
                }
                Err(Unsupported::new_err(
                    "futex wait would block the single-thread harness",
                ))
            }
            _ => Err(Unsupported::new_err(format!(
                "futex operation {y:#x} not modeled"
            ))),
        },
        101 | 115 if scheduled => {
            let req = if n == 101 { (1, 0, x) } else { (x, y, z) };
            wait::sleep(&scheduler, m, req, explicit)
        }
        113 => libc(a, a.call_method1("_clock", (x, y))?),
        114 | 406 => {
            if x > 15 {
                return Ok(-22);
            }
            if y != 0 {
                if !contains(m, y, 16, 2)? {
                    return Ok(-14);
                }
                let mut resolution = [0u8; 16];
                resolution[8] = 1;
                m.call_method1("write", (y, PyBytes::new(py, &resolution)))?;
            }
            Ok(0)
        }
        118..=121 | 123 | 140 | 141 => scheduling(a, m, n, x, y, z),
        124 if scheduled => crate::context::finish_turn(&scheduler, m, None),
        124 if a
            .getattr("env")?
            .call_method1("get", ("single_thread",))?
            .is_truthy()? =>
        {
            a.call_method1("_yield_thread", (m,))?.extract()
        }
        129..=131 if scheduled => wait::signal(&scheduler, a, n, args),
        240 if scheduled => wait::tgsigqueue(&scheduler, a, m, args),
        132 | 134 | 135 => signals(a, m, n, x, y, z, w),
        136 if scheduled => {
            if y != 8 {
                return Ok(-22);
            }
            if !contains(m, x, 8, 2)? {
                return Ok(-14);
            }
            let mut mask = 0u64;
            for signal in scheduler
                .getattr("current")?
                .getattr("signals")?
                .try_iter()?
            {
                mask |= 1u64 << (signal?.get_item(0)?.extract::<u32>()? - 1);
            }
            m.call_method1("wq", (x, mask))?;
            Ok(0)
        }
        137 if scheduled => wait::wait_signal(&scheduler, m, args, explicit),
        139 if scheduled => crate::signal::sigreturn(&scheduler, a, m),
        160 => crate::process::uname(a, m, x),
        163 | 164 => {
            let limits = a.getattr("rlimits")?;
            if !limits.contains(x)? {
                return Err(Unsupported::new_err(format!(
                    "rlimit resource {x} not supplied"
                )));
            }
            if n == 163 {
                let (cur, max) = limits.get_item(x)?.extract::<(u64, u64)>()?;
                m.call_method1(
                    "write",
                    (
                        y,
                        PyBytes::new(py, &[cur.to_le_bytes(), max.to_le_bytes()].concat()),
                    ),
                )?;
            } else {
                let cur = m.call_method1("rq", (y,))?.extract::<u64>()?;
                let max = m
                    .call_method1("rq", (y.saturating_add(8),))?
                    .extract::<u64>()?;
                if cur > max {
                    return Ok(-22);
                }
                limits.set_item(x, (cur, max))?;
            }
            Ok(0)
        }
        167 => crate::process::prctl(a, m, args),
        169 => libc(a, a.call_method1("_gettimeofday", (x, y))?),
        172 => a.getattr("pid")?.extract(),
        174..=177 => a.getattr("uid")?.extract(),
        178 => a.getattr("_active_tid")?.extract(),
        215 | 216 | 222 | 226 | 227 | 232 | 233 => crate::mapping::dispatch(a, m, n, args),
        220 if scheduled => crate::context::clone_thread(&scheduler, a, m, args),
        220 => {
            if !a
                .getattr("env")?
                .call_method1("get", ("single_thread",))?
                .is_truthy()?
            {
                return Err(Unsupported::new_err(
                    "clone requires an explicit thread scheduler model",
                ));
            }
            let event = PyDict::new(py);
            event.set_item("flags", format!("{x:#x}"))?;
            event.set_item("result", "-EAGAIN")?;
            m.call_method("substitute", ("clone-thread-unavailable",), Some(&event))?;
            Ok(-11)
        }
        270 | 271 => crate::process::process_vm(a, m, n, args),
        278 => crate::process::random(a, m, x, y, z),
        279 => file_io::memfd_create(a, m, x, y),
        291 => file_io::statx(a, m, x, y, z, w, args[4]),
        436 => file_io::close_range(a, m, x, y, z),
        _ if a.getattr("mode")?.eq("compat")? => {
            let opts = PyDict::new(py);
            opts.set_item("number", n)?;
            opts.set_item("result", -38)?;
            m.call_method("substitute", ("compat-unmodeled-syscall",), Some(&opts))?;
            Ok(-38)
        }
        _ => Err(Unsupported::new_err(format!("unmodeled syscall: {n}"))),
    }
}

fn report(m: &Object, name: &str, fields: &[(&str, u64)]) -> PyResult<()> {
    let kw = PyDict::new(m.py());
    for (key, value) in fields {
        kw.set_item(key, value)?;
    }
    m.call_method("substitute", (name,), Some(&kw))?;
    Ok(())
}
fn fcntl(a: &Object, m: &Object, fds: &Object, fd: u64, op: u64, arg: u64) -> ResultCode {
    if !fds.contains(fd)? {
        return Ok(-9);
    }
    let file = fds.get_item(fd)?;
    let flags = file.call_method1("get", ("flags", 0))?.extract::<u64>()?;
    match op {
        0 | 1030 => file_io::duplicate(a, m, fd, arg, false, op == 1030),
        1 => fds.call_method1("flags", (fd,))?.extract(),
        2 if arg <= 1 => {
            fds.call_method1("set_flags", (fd, arg))?;
            Ok(0)
        }
        2 => Ok(-22),
        3 => Ok((flags
            & if flags & O_PATH != 0 {
                O_PATH | 0x24000
            } else {
                0xc03
            }) as i64),
        _ if flags & O_PATH != 0 => Ok(-9),
        5 => {
            if !contains(m, arg, 32, 3)? {
                return Ok(-14);
            }
            let mut data: [u8; 32] = m.call_method1("read", (arg, 32))?.extract()?;
            let kind = i16::from_le_bytes([data[0], data[1]]);
            let whence = i16::from_le_bytes([data[2], data[3]]);
            if !matches!(kind, 0 | 1) || !matches!(whence, 0 | 1 | 2) {
                return Ok(-22);
            }
            // Single-process task groups share one POSIX lock owner, so no
            // other-owner lock can conflict; F_UNLCK reports the query cleanly.
            data[0] = 2;
            data[1] = 0;
            let py = m.py();
            m.call_method1("write", (arg, PyBytes::new(py, &data)))?;
            report(
                m,
                "fcntl-lock",
                &[("fd", fd), ("command", op), ("result", 0)],
            )?;
            Ok(0)
        }
        4 if arg & !0xc03 == 0 => {
            // F_SETFL ignores the access-mode bits and updates status flags.
            file.set_item("flags", (flags & !0xc00) | (arg & 0xc00))?;
            Ok(0)
        }
        4 => Ok(-22),
        6 | 7 => {
            report(
                m,
                "fcntl-lock",
                &[("fd", fd), ("command", op), ("result", 0)],
            )?;
            Ok(0)
        }
        1033 | 1034 => {
            let object = file.get_item("file")?;
            if !object.call_method1("get", ("memfd", false))?.is_truthy()? {
                return Ok(-22);
            }
            let seals: u32 = object.call_method1("get", ("seals", 0))?.extract()?;
            if op == 1034 {
                return Ok(seals as i64);
            }
            if arg & !0x1f != 0 {
                return Ok(-22);
            }
            if !object
                .call_method1("get", ("allow_seals", false))?
                .is_truthy()?
                || seals & 1 != 0
            {
                return Ok(-1);
            }
            object.set_item("seals", seals | arg as u32)?;
            Ok(0)
        }
        _ => Err(Unsupported::new_err(format!(
            "fcntl command {op:#x} not modeled"
        ))),
    }
}
fn fchmod(m: &Object, fds: &Object, fd: u64, mode: u64) -> ResultCode {
    if !fds.contains(fd)? {
        return Ok(-9);
    }
    let row = fds.get_item(fd)?;
    if row.call_method1("get", ("flags", 0))?.extract::<u64>()? & O_PATH != 0 {
        return Ok(-9);
    }
    if !row.contains("file")? {
        return Ok(-22);
    }
    let file = row.get_item("file")?;
    let current = file
        .call_method1("get", ("mode", 0))?
        .extract::<u32>()?;
    let kind = current & 0o170000;
    if !matches!(kind, 0o100000 | 0o040000) {
        return Ok(-22);
    }
    file.set_item("mode", kind | (mode as u32 & 0o7777))?;
    let _ = m;
    Ok(0)
}

fn path_call(a: &Object, m: &Object, n: u64, [dir, p, arg, flags, _, _]: [u64; 6]) -> ResultCode {
    if dir as u32 != AT_FDCWD || n == 38 && arg as u32 != AT_FDCWD {
        return Ok(if matches!(n, 53 | 79) { -22 } else { -9 });
    }
    if matches!(n, 53 | 79) && !matches!(flags, 0 | 0x100)
        || n == 48 && (flags != 0 || arg & !7 != 0)
    {
        return Ok(-22);
    }
    let decode = |ptr| a.call_method1("_vfs_path", (m, ptr));
    let path = match decode(p) {
        Err(e) if e.is_instance_of::<ExecutionError>(m.py()) => return Ok(-14),
        result => result?,
    };
    match n {
        48 => {
            let path = path.extract::<String>()?;
            return crate::file_io::access(a, &path, arg);
        }
        56 => return crate::file_io::open(a, m, &path, arg),
        78 => {
            let path = path.extract::<String>()?;
            return crate::file_io::readlink(a, m, &path, arg, flags);
        }
        79 => {
            let path = path.extract::<String>()?;
            return crate::file_io::stat_path(a, m, &path, arg, flags != 0);
        }
        _ => {}
    }
    let files = a.getattr("files")?;
    let dirs = a.getattr("directories")?;
    let vfs = a.getattr("vfs")?;
    if n == 34 {
        let result = files
            .call_method1("mkdir", (dirs, &path))?
            .extract::<i64>()?;
        if result == 0 {
            let opts = PyDict::new(m.py());
            opts.set_item("path", path)?;
            opts.set_item("mode", arg & 0o7777)?;
            m.call_method("substitute", ("vfs-mkdir",), Some(&opts))?;
        }
        return Ok(result);
    }
    if vfs.call_method1("protected", (&path,))?.is_truthy()? {
        return Ok(-30);
    }
    if n == 35 {
        if arg & !0x200 != 0 {
            return Ok(-22);
        }
        return files
            .call_method1("unlink", (dirs, path, arg != 0))?
            .extract();
    }
    if n == 38 {
        let new = match decode(flags) {
            Err(e) if e.is_instance_of::<ExecutionError>(m.py()) => return Ok(-14),
            result => result?,
        };
        if vfs.call_method1("protected", (&new,))?.is_truthy()? {
            return Ok(-30);
        }
        return files
            .call_method1("rename", (dirs, a.getattr("inodes")?, path, new))?
            .extract();
    }
    if dirs.contains(&path)? {
        return Ok(0);
    }
    if !files.contains(&path)? {
        return Ok(-2);
    }
    files
        .get_item(path)?
        .set_item("mode", 0o100000 | (arg & 0o7777))?;
    Ok(0)
}

fn scheduling(a: &Object, m: &Object, n: u64, x: u64, y: u64, z: u64) -> ResultCode {
    let tid = a.getattr("_active_tid")?.extract::<u64>()?;
    let pid = a.getattr("pid")?.extract::<u64>()?;
    let uid = a.getattr("uid")?.extract::<u64>()?;
    if n == 123 {
        if x != 0 && x != pid {
            return Ok(-3);
        }
        if y < 8 {
            return Ok(-22);
        }
        let cpus = a.getattr("cpus")?.extract::<u32>()?;
        m.call_method1(
            "wq",
            (
                z,
                u64::MAX
                    .checked_shr(64u32.saturating_sub(cpus))
                    .unwrap_or(0),
            ),
        )?;
        return Ok(8);
    }
    if n >= 140 {
        let priorities = a.getattr("_priorities")?;
        let which = x as u32;
        let who = y & 0xffffffff;
        if which > 2 {
            return Ok(-22);
        }
        let tids = if which == 0 {
            let id = if who == 0 { tid } else { who };
            if !priorities.contains(id)? {
                return Ok(-3);
            }
            vec![id]
        } else {
            if who != 0 && who != if which == 1 { pid } else { uid } {
                return Ok(-3);
            }
            priorities
                .call_method0("keys")?
                .try_iter()?
                .map(|v| v?.extract())
                .collect::<PyResult<Vec<u64>>>()?
        };
        let mut lowest = 20;
        for &id in &tids {
            lowest = lowest.min(priorities.get_item(id)?.extract::<i32>()?);
        }
        if n == 141 {
            return Ok((20 - lowest) as i64);
        }
        let nice = (z as i32).clamp(-20, 19);
        if uid != 0 {
            // RLIMIT_NICE allows lowering nice down to 20 - soft limit.
            let limit = a.getattr("rlimits")?.call_method1("get", (13u64,))?;
            let soft: u64 = if limit.is_none() {
                0
            } else {
                limit.extract::<(u64, u64)>()?.0
            };
            for &id in &tids {
                let current = priorities.get_item(id)?.extract::<i32>()?;
                if nice < current && (20 - nice as i64) as u64 > soft {
                    return Ok(-13);
                }
            }
        }
        for id in tids {
            priorities.set_item(id, nice)?;
        }
        return Ok(0);
    }
    if (x as i32) < 0 {
        return Ok(-22);
    }
    let task = if x as u32 == 0 { tid } else { x & 0xffffffff };
    let policies = a.getattr("_schedulers")?;
    if !policies.contains(task)? {
        return Ok(-3);
    }
    let old = policies.get_item(task)?.extract::<u32>()?;
    if n == 120 {
        return Ok(old as i64);
    }
    let params = if n == 119 { z } else { y };
    if params == 0 {
        return Ok(-22);
    }
    if !contains(m, params, 4, if n == 121 { 2 } else { 1 })? {
        return Ok(-14);
    }
    if n == 121 {
        m.call_method1("write", (params, PyBytes::new(m.py(), &[0; 4])))?;
        return Ok(0);
    }
    let policy = if n == 119 { y as u32 } else { old };
    if matches!(policy, 1 | 2) && uid != 0 {
        return Ok(-1);
    }
    if !matches!(policy, 0 | 3 | 5)
        || m.call_method1("read", (params, 4))?.extract::<[u8; 4]>()? != [0; 4]
    {
        return Ok(-22);
    }
    policies.set_item(task, policy)?;
    Ok(0)
}

fn signals(a: &Object, m: &Object, n: u64, x: u64, y: u64, z: u64, w: u64) -> ResultCode {
    let py = m.py();
    let meta = PyDict::new(py);
    meta.set_item("delivery", "modeled")?;
    let name = match n {
        132 => {
            let current = if x != 0 {
                Some(m.call_method1("read", (x, 24))?)
            } else {
                None
            };
            if y != 0 {
                m.call_method1("write", (y, a.getattr("altstack")?))?;
            }
            if let Some(current) = current {
                a.setattr("altstack", current)?;
            }
            meta.set_item("requested", x != 0)?;
            "sigaltstack"
        }
        134 => {
            if !(1..=64).contains(&x) || matches!(x, 9 | 19) || w != 8 {
                return Ok(-22);
            }
            let table = a.getattr("sigactions")?;
            if z != 0 {
                m.call_method1(
                    "write",
                    (
                        z,
                        table.call_method1("get", (x, PyBytes::new(py, &[0; 32])))?,
                    ),
                )?;
            }
            if y != 0 {
                table.set_item(x, m.call_method1("read", (y, 32))?)?;
            }
            meta.set_item("signum", x)?;
            meta.set_item("installed", y != 0)?;
            "signal-action"
        }
        _ => {
            if x > 2 || w != 8 {
                return Ok(-22);
            }
            let prev = a.getattr("sigmask")?.extract::<u64>()?;
            if z != 0 {
                m.call_method1("wq", (z, prev))?;
            }
            if y != 0 {
                let mask = m.call_method1("rq", (y,))?.extract::<u64>()? & !((1 << 8) | (1 << 18));
                a.setattr(
                    "sigmask",
                    match x {
                        0 => prev | mask,
                        1 => prev & !mask,
                        _ => mask,
                    },
                )?;
            }
            meta.set_item("how", x)?;
            "signal-mask"
        }
    };
    m.call_method("substitute", (name,), Some(&meta))?;
    Ok(0)
}

fn futex(
    s: &Object,
    m: &Object,
    [address, opcode, value, timeout, target, mask]: [u64; 6],
    explicit: bool,
) -> ResultCode {
    if opcode & !0x1ff != 0 || address % 4 != 0 {
        return Ok(-22);
    }
    if !contains(m, address, 4, 1)? {
        return Ok(-14);
    }
    let op = opcode & 127;
    let value = value as u32;
    let bitset = if matches!(op, 9 | 10) {
        mask as u32
    } else {
        u32::MAX
    };
    if bitset == 0 || (opcode & 256 != 0 && op != 9) {
        return Ok(-22);
    }
    let word = || -> PyResult<u32> {
        Ok(u32::from_le_bytes(
            m.call_method1("read", (address, 4))?.extract()?,
        ))
    };
    match op {
        1 | 10 => {
            if value > i32::MAX as u32 {
                return Ok(-22);
            }
            wait::wake(s, address, value, bitset, 0, 0)
        }
        3 | 4 => {
            let count = timeout as u32;
            if value > i32::MAX as u32
                || count > i32::MAX as u32
                || target == address
                || target % 4 != 0
            {
                return Ok(-22);
            }
            if !contains(m, target, 4, 1)? {
                return Ok(-14);
            }
            if op == 4 && word()? != mask as u32 {
                return Ok(-11);
            }
            wait::wake(s, address, value, bitset, target, count)
        }
        0 | 9 => {
            if word()? != value {
                return Ok(-11);
            }
            let clock = u32::from(opcode & 256 == 0);
            let mut deadline = None;
            if timeout != 0 {
                let duration = wait::timespec(m, timeout)?;
                if duration < 0 {
                    return Ok(duration as i64);
                }
                let now = wait::now(s, clock)?;
                let when = if op == 0 {
                    now.saturating_add(duration as u128)
                } else {
                    duration as u128
                };
                if when <= now {
                    return Ok(-110);
                }
                deadline = Some(when);
            }
            let task = s.getattr("current")?;
            let tid = task.getattr("tid")?.extract::<u32>()?;
            let ready = s.getattr("ready")?;
            let wait = PyDict::new(s.py());
            wait.set_item("address", address)?;
            wait.set_item("mask", bitset)?;
            ready.call_method1("park", (tid, address, bitset))?;
            wait::block(s, "futex", &wait, clock, deadline, explicit)
        }
        _ => Err(Unsupported::new_err(format!(
            "native futex operation {opcode:#x}"
        ))),
    }
}
