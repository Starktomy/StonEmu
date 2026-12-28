//! Scheduling at guest syscall boundaries. Never park the host on virtual time.
use crate::syscall::{contains, ExecutionError};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict},
};

type Obj<'p> = Bound<'p, PyAny>;

pub fn now(s: &Obj, clock: u32) -> PyResult<u128> {
    let a = s.getattr("android")?;
    if clock == 0 {
        a.getattr("now")?.extract()
    } else {
        a.getattr("clocks")?
            .call_method1("get", (clock, 0))?
            .extract()
    }
}
pub fn timespec(m: &Obj, address: u64) -> PyResult<i128> {
    if !contains(m, address, 16, 1)? {
        return Ok(-14);
    }
    let data = m
        .call_method1("read", (address, 16))?
        .extract::<[u8; 16]>()?;
    let seconds = i64::from_le_bytes(data[..8].try_into().unwrap());
    let ns = i64::from_le_bytes(data[8..].try_into().unwrap());
    if seconds < 0 || !(0..1_000_000_000).contains(&ns) {
        return Ok(-22);
    }
    Ok(seconds as i128 * 1_000_000_000 + ns as i128)
}

pub fn block(
    s: &Obj,
    kind: &str,
    wait: &Bound<'_, PyDict>,
    clock: u32,
    deadline: Option<u128>,
    explicit: bool,
) -> PyResult<i64> {
    if !s.getattr("running")?.is_truthy()? {
        return Err(ExecutionError::new_err(
            "guest wait requires an active task scheduler",
        ));
    }
    let task = s.getattr("current")?;
    let tid = task.getattr("tid")?;
    let m = s.getattr("machine")?;
    wait.set_item("kind", kind)?;
    wait.set_item("deadline", deadline)?;
    wait.set_item("clock", clock)?;
    wait.set_item("explicit", explicit)?;
    task.setattr("wait", wait)?;
    if let Some(when) = deadline {
        s.getattr("ready")?
            .call_method1("deadline", (&tid, clock, when))?;
    }
    s.setattr("action", "block")?;
    let fields = PyDict::new(s.py());
    fields.set_item("tid", tid)?;
    fields.set_item("deadline_ns", deadline)?;
    if kind == "futex" {
        fields.set_item(
            "address",
            format!(
                "{:#x}",
                wait.as_any().get_item("address")?.extract::<u64>()?
            ),
        )?;
        m.call_method("event", ("futex-wait",), Some(&fields))?;
    } else {
        fields.set_item("wait", kind)?;
        m.call_method("event", ("task-wait",), Some(&fields))?;
    }
    m.getattr("backend")?.call_method0("emu_stop")?;
    Ok(0)
}

#[pyfunction]
pub fn wait_binder(s: &Obj, process: &Obj, arg: u64, explicit: bool) -> PyResult<i64> {
    block(s, "binder", &PyDict::new(s.py()), 1, None, explicit)?;
    s.getattr("current")?
        .setattr("binder_wait", (process, arg))?;
    Ok(0)
}

#[pyfunction]
pub fn resume(s: &Obj, task: &Obj, result: i64) -> PyResult<()> {
    let explicit = task.getattr("wait")?.get_item("explicit")?;
    for field in ["wait", "poll_file", "binder_wait"] {
        task.setattr(field, s.py().None())?;
    }
    task.setattr("resume", (result, explicit))?;
    s.getattr("ready")?
        .call_method1("append", (task.getattr("tid")?,))?;
    Ok(())
}

pub fn sleep(
    s: &Obj,
    m: &Obj,
    (clock, flags, request): (u64, u64, u64),
    explicit: bool,
) -> PyResult<i64> {
    if !matches!(clock, 0 | 1 | 7) || flags > 1 {
        return Ok(-22);
    }
    let duration = timespec(m, request)?;
    if duration < 0 {
        return Ok(duration as i64);
    }
    let clock = clock as u32;
    let start = now(s, clock)?;
    let until = if flags == 1 {
        duration as u128
    } else {
        start.saturating_add(duration as u128)
    };
    if until <= start {
        return Ok(0);
    }
    block(
        s,
        "sleep",
        &PyDict::new(s.py()),
        clock,
        Some(until),
        explicit,
    )
}

fn signal_info(s: &Obj, ptr: u64, signal: u32, code: i32) -> PyResult<i64> {
    if ptr != 0 {
        let m = s.getattr("machine")?;
        if !contains(&m, ptr, 128, 2)? {
            return Ok(-14);
        }
        let a = s.getattr("android")?;
        let mut info = [0u8; 128];
        info[..4].copy_from_slice(&signal.to_le_bytes());
        info[8..12].copy_from_slice(&code.to_le_bytes());
        info[16..20].copy_from_slice(&a.getattr("pid")?.extract::<u32>()?.to_le_bytes());
        info[20..24].copy_from_slice(&a.getattr("uid")?.extract::<u32>()?.to_le_bytes());
        m.call_method1("write", (ptr, PyBytes::new(s.py(), &info)))?;
    }
    Ok(signal.into())
}

pub fn wait_signal(
    s: &Obj,
    m: &Obj,
    [addr, info, timeout, size, _, _]: [u64; 6],
    explicit: bool,
) -> PyResult<i64> {
    if size != 8 {
        return Ok(-22);
    }
    if !contains(m, addr, 8, 1)? || info != 0 && !contains(m, info, 128, 2)? {
        return Ok(-14);
    }
    let mask = m.call_method1("rq", (addr,))?.extract::<u64>()? & !((1 << 8) | (1 << 18));
    let pending = s.getattr("current")?.getattr("signals")?;
    // Prefer the lowest signal number, then FIFO for equal real-time signals.
    if let Some((index, (signal, code))) = pending
        .extract::<Vec<(u32, i32)>>()?
        .into_iter()
        .enumerate()
        .filter(|(_, (sig, _))| mask & (1u64 << (sig - 1)) != 0)
        .min_by_key(|(_, (sig, _))| *sig)
    {
        pending.del_item(index)?;
        return signal_info(s, info, signal, code);
    }
    let deadline = if timeout != 0 {
        let duration = timespec(m, timeout)?;
        if duration < 0 {
            return Ok(duration as i64);
        }
        if duration == 0 {
            return Ok(-11);
        }
        Some(now(s, 1)?.saturating_add(duration as u128))
    } else {
        None
    };
    let wait = PyDict::new(s.py());
    wait.set_item("mask", mask)?;
    wait.set_item("info", info)?;
    block(s, "signal", &wait, 1, deadline, explicit)
}

fn accepts(wait: &Obj, bit: u64) -> PyResult<bool> {
    Ok(!wait.is_none()
        && wait.get_item("kind")?.eq("signal")?
        && wait.get_item("mask")?.extract::<u64>()? & bit != 0)
}
fn queue_to_task(
    s: &Obj,
    a: &Obj,
    task: &Obj,
    signal: u64,
    code: i32,
) -> PyResult<i64> {
    let action = a.getattr("sigactions")?.call_method1("get", (signal,))?;
    let handler = if action.is_none() {
        0
    } else {
        let data = action.extract::<Vec<u8>>()?;
        if data.len() < 8 {
            0
        } else {
            u64::from_le_bytes(data[..8].try_into().unwrap())
        }
    };
    if handler == 1 && signal != 9 && signal != 19 {
        return Ok(0);
    }
    let queued = crate::signal::queue_pending(s, a, task, signal as u32, code)?;
    if queued < 0 {
        return Ok(queued);
    }
    let current = s.getattr("current")?;
    if !task.is(&current) {
        let mask = task.getattr("sigmask")?.extract::<u64>()?;
        let deliverable = signal == 9 || signal == 19 || mask & (1u64 << (signal - 1)) == 0;
        if deliverable {
            crate::signal::interruptible_wake(s, task)?;
        }
    }
    Ok(0)
}

pub fn signal(s: &Obj, a: &Obj, n: u64, [x, y, z, _, _, _]: [u64; 6]) -> PyResult<i64> {
    let pid = a.getattr("pid")?.extract::<u64>()?;
    if (n == 129 && x != 0 || n == 131) && x != pid {
        return Ok(-3);
    }
    let (tid, signal) = match n {
        129 => (pid, y),
        130 => (x, y),
        _ => (y, z),
    };
    let tasks = s.getattr("tasks")?;
    let mut task = tasks.call_method1("get", (tid,))?;
    if task.is_none() {
        return Ok(-3);
    }
    if signal > 64 {
        return Ok(-22);
    }
    if signal == 0 {
        return Ok(0);
    }
    let bit = 1u64 << (signal - 1);
    if n == 129 {
        for candidate in tasks.call_method0("values")?.try_iter()? {
            let candidate = candidate?;
            if accepts(&candidate.getattr("wait")?, bit)? {
                task = candidate;
                break;
            }
        }
    }
    let code = if n == 129 { 0 } else { -6 };
    let wait = task.getattr("wait")?;
    if accepts(&wait, bit)? {
        let value = signal_info(s, wait.get_item("info")?.extract()?, signal as u32, code)?;
        resume(s, &task, value)?;
        return Ok(0);
    }
    if n == 129 {
        let current = task.clone();
        let mut selected = None;
        let mut fallback = None;
        for candidate in tasks.call_method0("values")?.try_iter()? {
            let candidate = candidate?;
            if fallback.is_none() {
                fallback = Some(candidate.clone());
            }
            let mask = if candidate.is(&s.getattr("current")?) {
                a.getattr("sigmask")?.extract::<u64>()?
            } else {
                candidate.getattr("sigmask")?.extract::<u64>()?
            };
            if signal == 9 || signal == 19 || mask & bit == 0 {
                selected = Some(candidate);
                break;
            }
        }
        task = selected.or(fallback).unwrap_or(current);
    }
    queue_to_task(s, a, &task, signal, code)
}

pub fn tgsigqueue(s: &Obj, a: &Obj, m: &Obj, [tgid, tid, signal, uinfo, _, _]: [u64; 6]) -> PyResult<i64> {
    let pid = a.getattr("pid")?.extract::<u64>()?;
    if tgid != pid {
        return Ok(-3);
    }
    let tasks = s.getattr("tasks")?;
    let task = tasks.call_method1("get", (tid,))?;
    if task.is_none() {
        return Ok(-3);
    }
    if signal > 64 {
        return Ok(-22);
    }
    if signal == 0 {
        return Ok(0);
    }
    if uinfo == 0 || !contains(m, uinfo, 128, 1)? {
        return Ok(-14);
    }
    let data = m.call_method1("read", (uinfo, 128))?.extract::<Vec<u8>>()?;
    if data.len() != 128 {
        return Ok(-14);
    }
    let signo = i32::from_le_bytes(data[..4].try_into().unwrap());
    let code = i32::from_le_bytes(data[8..12].try_into().unwrap());
    if signo != signal as i32 || code > 0 {
        return Ok(-22);
    }
    let bit = 1u64 << (signal - 1);
    let wait = task.getattr("wait")?;
    if accepts(&wait, bit)? {
        let value = signal_info(s, wait.get_item("info")?.extract()?, signal as u32, code)?;
        resume(s, &task, value)?;
        return Ok(0);
    }
    queue_to_task(s, a, &task, signal, code)
}

fn clocks(s: &Obj) -> PyResult<[u128; 3]> {
    Ok([now(s, 0)?, now(s, 1)?, now(s, 7)?])
}
pub fn wake_due(s: &Obj, ready: &Obj) -> PyResult<()> {
    let current = now(s, 1)?;
    while let Some(token) = ready
        .call_method1("due", (current,))?
        .extract::<Option<u64>>()?
    {
        let timer = s.getattr("_timers")?.call_method1("pop", (token,))?;
        timer
            .get_item(0)?
            .call1(timer.get_item(1)?.cast_into::<pyo3::types::PyTuple>()?)?;
    }
    // Device delivery wins a tie with an epoll timeout.
    s.call_method0("_poll_waiters")?;
    for tid in ready
        .call_method1("expired", (clocks(s)?,))?
        .extract::<Vec<u32>>()?
    {
        let task = s.getattr("tasks")?.get_item(tid)?;
        let kind = task.getattr("wait")?.get_item("kind")?;
        let result = if kind.eq("futex")? {
            -110
        } else if kind.eq("signal")? {
            -11
        } else {
            0
        };
        resume(s, &task, result)?;
    }
    Ok(())
}
pub fn advance(s: &Obj, ready: &Obj) -> PyResult<Option<String>> {
    let current = clocks(s)?;
    let Some(mut delay) = ready
        .call_method1("delay", (current,))?
        .extract::<Option<u128>>()?
    else {
        return Ok(None);
    };
    let mut reason = None;
    if s.call_method0("_at_main_poll")?.is_truthy()? {
        let limit = s
            .getattr("_epoll_boundary")?
            .get_item(1)?
            .extract::<u128>()?
            .saturating_sub(current[1]);
        if delay > limit {
            delay = limit;
            reason = Some("epoll_virtual_timeout".into());
        }
    }
    let a = s.getattr("android")?;
    let counters = a.getattr("clocks")?;
    let time = current[0].saturating_add(delay);
    a.setattr("now", time)?;
    for clock in [1, 4, 5, 6, 7] {
        if counters.contains(clock)? {
            counters.set_item(
                clock,
                counters
                    .get_item(clock)?
                    .extract::<u128>()?
                    .saturating_add(delay),
            )?;
        }
    }
    a.getattr("vfs")?.setattr("now", time)?;
    wake_due(s, ready)?;
    Ok(reason)
}

#[pyfunction]
pub fn wake_timers(s: &Obj) -> PyResult<()> {
    let ready = s.getattr("ready")?;
    wake_due(s, &ready)
}

#[pyfunction]
pub fn wake(
    s: &Obj,
    address: u64,
    count: u32,
    mask: u32,
    target: u64,
    move_count: u32,
) -> PyResult<i64> {
    let (woken, moved) = s
        .getattr("ready")?
        .call_method1("wake", (address, mask, count, target, move_count))?
        .extract::<(Vec<u32>, Vec<u32>)>()?;
    let tasks = s.getattr("tasks")?;
    for tid in &woken {
        resume(s, &tasks.get_item(*tid)?, 0)?;
    }
    for tid in &moved {
        tasks
            .get_item(*tid)?
            .getattr("wait")?
            .set_item("address", target)?;
    }
    let m = s.getattr("machine")?;
    let fields = PyDict::new(s.py());
    fields.set_item("address", format!("{address:#x}"))?;
    fields.set_item("count", woken.len())?;
    m.call_method("event", ("futex-wake",), Some(&fields))?;
    if target != 0 {
        fields.del_item("count")?;
        fields.set_item("target", format!("{target:#x}"))?;
        fields.set_item("woken", woken.len())?;
        fields.set_item("moved", moved.len())?;
        m.call_method("event", ("futex-requeue",), Some(&fields))?;
    }
    Ok((woken.len() + moved.len()) as i64)
}
