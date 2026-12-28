//! Cooperative ART thread turns. The CPU remains Unicorn. Avoid borrowing
//! mutable Rust state across emu_start: it can re-enter any guest syscall.
use crate::syscall::{contains, ExecutionError, Unsupported};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict},
};
use std::time::Instant;

type Obj<'p> = Bound<'p, PyAny>;
const LOCAL: [(&str, &str); 5] = [
    ("sigmask", "sigmask"),
    ("altstack", "altstack"),
    ("name", "thread_name"),
    ("dlerror", "dlerror_text"),
    ("dl_iterate", "_dl_iterate_states"),
];

struct Runtime<'p> {
    scheduler: Obj<'p>,
    android: Obj<'p>,
    machine: Obj<'p>,
    backend: Obj<'p>,
    main: Obj<'p>,
    ready: Obj<'p>,
}

impl Runtime<'_> {
    fn capture(&self, task: &Obj) -> PyResult<()> {
        let a = &self.android;
        for (field, source) in LOCAL {
            task.setattr(field, a.getattr(source)?)?;
        }
        a.getattr("_thread_names")?
            .set_item(task.getattr("tid")?, task.getattr("name")?)?;
        task.setattr(
            "constructors",
            self.machine.getattr("dynamic_constructors")?,
        )?;
        let linker = a.getattr("linker")?;
        if !linker.is_none() {
            task.setattr("pending_loads", linker.getattr("pending")?)?;
        }
        Ok(())
    }
    fn activate(&self, task: &Obj) -> PyResult<()> {
        let (a, m) = (&self.android, &self.machine);
        let py = m.py();
        self.scheduler.setattr("current", task)?;
        let ctx = task.getattr("context")?;
        if !ctx.is_none() {
            self.backend.call_method1("context_restore", (ctx,))?;
            task.setattr("context", py.None())?;
        }
        let tls = task.getattr("tls")?.extract::<u64>()?;
        m.call_method1("set_thread_pointer", (tls,))?;
        m.setattr("tls", tls)?;
        m.setattr("thread", task.getattr("thread")?)?;
        m.setattr("dtv", m.call_method1("rq", (tls,))?)?;
        m.setattr(
            "bionic_tls",
            m.call_method1("rq", (tls.saturating_sub(8),))?,
        )?;
        m.setattr("active_stack", task.getattr("stack")?)?;
        a.setattr("errno", task.getattr("errno")?)?;
        a.setattr("_active_tid", task.getattr("tid")?)?;
        for (field, dest) in LOCAL {
            a.setattr(dest, task.getattr(field)?)?;
        }
        m.setattr("dynamic_constructors", task.getattr("constructors")?)?;
        let linker = a.getattr("linker")?;
        if !linker.is_none() {
            linker.setattr("pending", task.getattr("pending_loads")?)?;
        }
        if let Some((mut result, explicit)) =
            task.getattr("resume")?.extract::<Option<(i64, bool)>>()?
        {
            task.setattr("resume", py.None())?;
            if explicit && result < 0 {
                result = a.call_method1("error", (-result,))?.extract()?;
            }
            m.call_method1("set_reg", (0, result))?;
        }
        Ok(())
    }
    fn suspend(&self, reason: String) -> PyResult<Option<String>> {
        self.activate(&self.main)?;
        self.scheduler.setattr("suspended", true)?;
        Ok(Some(reason))
    }
    fn idle(&self) -> PyResult<bool> {
        Ok(self.scheduler.call_method0("_at_main_poll")?.is_truthy()?
            && !self
                .scheduler
                .call_method0("_external_wait_pending")?
                .is_truthy()?)
    }
}

#[pyfunction]
pub fn run_tasks(
    s: &Obj,
    address: u64,
    timeout: f64,
    mut remaining: u64,
    pc_register: u32,
) -> PyResult<Option<String>> {
    let m = s.getattr("machine")?;
    let py = s.py();
    let runtime = Runtime {
        scheduler: s.clone(),
        android: s.getattr("android")?,
        machine: m.clone(),
        backend: m.getattr("backend")?,
        main: s.getattr("main")?,
        ready: s.getattr("ready")?,
    };
    let backend = &runtime.backend;
    let mut task = runtime.main.clone();
    let sentinel = m.getattr("sentinel")?.extract::<u64>()?;
    runtime.capture(&task)?;
    backend.call_method1("reg_write", (pc_register, address))?;
    let began = Instant::now();
    let ready = || runtime.ready.is_truthy();
    let pc = || {
        backend
            .call_method1("reg_read", (pc_register,))?
            .extract::<u64>()
    };
    let tasks = s.getattr("tasks")?;
    let quantum = s.getattr("quantum")?.extract::<u64>()?;
    loop {
        runtime.activate(&task)?;
        crate::signal::deliver_pending(
            &runtime.scheduler,
            &runtime.android,
            &runtime.machine,
            &task,
        )?;
        s.setattr("action", py.None())?;
        let time = timeout - began.elapsed().as_secs_f64();
        if time <= 0.0 || remaining == 0 {
            m.setattr(
                "failure",
                "native task scheduler execution budget exhausted",
            )?;
            return Ok(None);
        }
        let max = if tasks.len()? > 1 {
            quantum
        } else {
            quantum.saturating_mul(10)
        };
        let count = (remaining / 2).min(max).max(1);
        let opts = PyDict::new(py);
        opts.set_item("timeout", ((time * 1e6) as u64).max(1))?;
        opts.set_item("count", count)?;
        backend.call_method("emu_start", (pc()?, sentinel), Some(&opts))?;
        remaining -= count;
        if !m.getattr("failure")?.is_none() || backend.call_method0("timed_out")?.is_truthy()? {
            return Ok(None);
        }
        if pc()? == sentinel {
            if !task.is(&runtime.main) {
                m.setattr("failure", "guest clone thread returned without exit")?;
            } else {
                runtime.capture(&task)?;
            }
            return Ok(None);
        }
        runtime.capture(&task)?;
        let action = s.getattr("action")?;
        let mut blocked = action.eq("block")?;
        if action.eq("sigreturn")? {
            crate::signal::apply_sigreturn(&runtime.machine, &task)?;
            s.setattr("action", py.None())?;
            blocked = false;
        }
        if action.eq("exit")? {
            s.call_method1("_reap", (&task,))?;
        } else {
            task.setattr("context", backend.call_method0("context_save")?)?;
            if !blocked {
                runtime
                    .ready
                    .call_method1("append", (task.getattr("tid")?,))?;
            }
        }
        crate::wait::wake_due(s, &runtime.ready)?;
        if !ready()? {
            if let Some(reason) = crate::wait::advance(s, &runtime.ready)? {
                return runtime.suspend(reason);
            }
        }
        if !ready()? {
            if runtime.idle()? {
                return runtime.suspend("epoll_idle".into());
            }
            s.call_method1("_wait_external", (timeout - began.elapsed().as_secs_f64(),))?;
            if !ready()? && runtime.idle()? {
                return runtime.suspend("epoll_idle".into());
            }
        }
        if !ready()? {
            if m.getattr("failure")?.is_none() {
                m.setattr(
                    "failure",
                    "guest deadlock: every runnable thread is blocked",
                )?;
            }
            return Ok(None);
        }
        task = tasks.get_item(runtime.ready.call_method0("popleft")?)?;
    }
}

const PARENT_SETTID: u64 = 0x100000;
const CHILD_CLEARTID: u64 = 0x200000;
const CHILD_SETTID: u64 = 0x1000000;
// Bionic pthreads share VM, fs, fd table, signals and thread group. TLS is mandatory.
const CLONE_THREAD: u64 = 0x10000;
const REQUIRED: u64 = 0x100 | 0x200 | 0x400 | 0x800 | CLONE_THREAD | 0x80000;
const ALLOWED: u64 = REQUIRED | 0x40000 | PARENT_SETTID | CHILD_CLEARTID | CHILD_SETTID;

pub fn clone_thread(
    s: &Obj,
    a: &Obj,
    m: &Obj,
    [flags, stack, parent_tid, tls, child_tid, _]: [u64; 6],
) -> PyResult<i64> {
    let py = s.py();
    if !s.getattr("running")?.is_truthy()? {
        return Err(ExecutionError::new_err(
            "clone requires an active native task scheduler",
        ));
    }
    if flags & !ALLOWED != 0 || flags & REQUIRED != REQUIRED {
        if flags & CLONE_THREAD == 0 {
            let event = PyDict::new(py);
            event.set_item("flags", format!("{flags:#x}"))?;
            event.set_item("result", "-ENOSYS")?;
            m.call_method("substitute", ("clone-process-unavailable",), Some(&event))?;
            return Ok(-38);
        }
        return Err(Unsupported::new_err(format!(
            "non-thread clone flags {flags:#x}"
        )));
    }
    let tasks = s.getattr("tasks")?;
    let tid = s.getattr("next_tid")?.extract::<u32>()?;
    if tasks.len()? >= 128 || tid >= 1 << 31 {
        return Ok(-11);
    }
    if stack % 16 != 0 || tls < 8 || !contains(m, stack, 16, 3)? || !contains(m, tls - 8, 64, 3)? {
        return Ok(-14);
    }
    for task in tasks.call_method0("values")?.try_iter()? {
        if task?.getattr("tls")?.eq(tls)? {
            return Ok(-22);
        }
    }
    for (bits, ptr) in [
        (PARENT_SETTID, parent_tid),
        (CHILD_SETTID | CHILD_CLEARTID, child_tid),
    ] {
        if flags & bits != 0 && (ptr == 0 || !contains(m, ptr, 4, 2)?) {
            return Ok(-14);
        }
    }
    let pthread = m.call_method1("rq", (tls + 8,))?.extract::<u64>()?;
    if !contains(m, pthread, 0x304, 3)? {
        return Err(Unsupported::new_err(
            "clone requires a valid Android ARM64 pthread TLS block",
        ));
    }
    let mut low = None;
    for region in m.getattr("regions")?.try_iter()? {
        let region = region?;
        let base = region.getattr("address")?.extract::<u64>()?;
        if base <= stack && stack - base < region.getattr("size")?.extract::<u64>()? {
            low = Some(base);
            break;
        }
    }
    let Some(low) = low else { return Ok(-14) };
    let fields = PyDict::new(py);
    fields.set_item(
        "clear_tid",
        if flags & CHILD_CLEARTID != 0 {
            child_tid
        } else {
            0
        },
    )?;
    fields.set_item("sigmask", a.getattr("sigmask")?)?;
    fields.set_item("name", a.getattr("thread_name")?)?;
    let child = s.getattr("main")?.get_type().call(
        (tid, tls, pthread, pthread + 0x300, (low, stack + 16)),
        Some(&fields),
    )?;
    let backend = m.getattr("backend")?;
    let sp = py
        .import("unicorn.arm64_const")?
        .getattr("UC_ARM64_REG_SP")?;
    // Even if building the child context fails, execution belongs to the parent.
    let saved = backend.call_method0("context_save")?;
    let created = (|| -> PyResult<()> {
        m.call_method1("set_reg", (0, 0))?;
        backend.call_method1("reg_write", (sp, stack))?;
        m.call_method1("set_thread_pointer", (tls,))?;
        child.setattr("context", backend.call_method0("context_save")?)
    })();
    backend.call_method1("context_restore", (saved,))?;
    created?;
    let loader = a.getattr("loader")?;
    if loader.is_truthy()? {
        let kw = PyDict::new(py);
        kw.set_item("native", true)?;
        loader.call_method("attach_tls", (tls,), Some(&kw))?;
    }
    for (bits, ptr) in [(PARENT_SETTID, parent_tid), (CHILD_SETTID, child_tid)] {
        if flags & bits != 0 {
            m.call_method1("write", (ptr, PyBytes::new(py, &tid.to_le_bytes())))?;
        }
    }
    s.setattr("next_tid", tid + 1)?;
    tasks.set_item(tid, child)?;
    let parent = s.getattr("current")?.getattr("tid")?;
    for name in ["_priorities", "_schedulers"] {
        let table = a.getattr(name)?;
        table.set_item(tid, table.get_item(&parent)?)?;
    }
    let resolver = a.getattr("vfs")?.getattr("resolver")?;
    if resolver.is_truthy()? {
        resolver
            .getattr("proc")?
            .call_method1("add_thread", (tid,))?;
    }
    s.getattr("ready")?.call_method1("append", (tid,))?;
    let event = PyDict::new(py);
    event.set_item("tid", tid)?;
    event.set_item("parent", parent)?;
    event.set_item("flags", format!("{flags:#x}"))?;
    event.set_item("tls", format!("{tls:#x}"))?;
    m.call_method("event", ("task-clone",), Some(&event))?;
    Ok(tid.into())
}
pub fn finish_turn(s: &Obj, m: &Obj, status: Option<u64>) -> PyResult<i64> {
    if let Some(status) = status {
        if s.getattr("current")?.is(&s.getattr("main")?) {
            return Err(ExecutionError::new_err(format!(
                "guest main thread exited with status {status}"
            )));
        }
    }
    s.setattr("action", if status.is_some() { "exit" } else { "yield" })?;
    m.getattr("backend")?.call_method0("emu_stop")?;
    Ok(0)
}
