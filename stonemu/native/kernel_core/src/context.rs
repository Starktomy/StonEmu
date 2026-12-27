//! Cooperative ART thread turns. The CPU remains Unicorn. Avoid borrowing
//! mutable Rust state across emu_start: it can re-enter any guest syscall.
use pyo3::{prelude::*, types::PyDict};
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
        if action.eq("exit")? {
            s.call_method1("_reap", (&task,))?;
        } else {
            task.setattr("context", backend.call_method0("context_save")?)?;
            if !action.eq("block")? {
                runtime
                    .ready
                    .call_method1("append", (task.getattr("tid")?,))?;
            }
        }
        s.call_method0("_wake_due")?;
        if !ready()? {
            if let Some(reason) = s
                .call_method0("_advance_time")?
                .extract::<Option<String>>()?
            {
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
