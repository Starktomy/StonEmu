//! Linux ARM64 signal frame delivery and return. Frames follow the kernel
//! rt_sigframe/ucontext layout used by API 33 bionic and the arm64 kernel.
use crate::syscall::{contains, ExecutionError, Unsupported};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PyList},
};

type Obj<'p> = Bound<'p, PyAny>;

const FRAME_SIZE: u64 = 4688;
const FRAME_TOTAL: u64 = FRAME_SIZE + 16;
const UC_STACK_OFFSET: usize = 144;
const UC_SIGMASK_OFFSET: usize = 168;
const UC_MCONTEXT_OFFSET: usize = 304;
const MC_REGS_OFFSET: usize = 312;
const MC_SP_OFFSET: usize = 560;
const MC_PC_OFFSET: usize = 568;
const MC_PSTATE_OFFSET: usize = 576;
const FPSIMD_MAGIC: u32 = 0x46508001;
const FPSIMD_OFFSET: usize = 592;
const FPSIMD_SIZE: u32 = 528;

const SA_SIGINFO: u64 = 0x00000004;
const SA_RESTORER: u64 = 0x04000000;
const SA_ONSTACK: u64 = 0x08000000;
const SA_NODEFER: u64 = 0x40000000;
const SA_RESETHAND: u64 = 0x80000000;

const REG_SP: u32 = 4;
const REG_PC: u32 = 260;
const REG_PSTATE: u32 = 265;
const REG_Q0: u32 = 104;
const REG_FPCR: u32 = 291;
const REG_FPSR: u32 = 292;

const RESTORER_CODE: [u8; 12] = [
    0x68, 0x11, 0x80, 0xd2, // mov x8, #139 (__NR_rt_sigreturn)
    0x01, 0x00, 0x00, 0xd4, // svc #0
    0xc0, 0x03, 0x5f, 0xd6, // ret (never reached on success)
];

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
fn get_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
fn get_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn backend_read(m: &Obj, register: u32) -> PyResult<u64> {
    m.getattr("backend")?
        .call_method1("reg_read", (register,))?
        .extract()
}
fn backend_write(m: &Obj, register: u32, value: u64) -> PyResult<()> {
    m.getattr("backend")?
        .call_method1("reg_write", (register, value))?;
    Ok(())
}

fn action_bytes(a: &Obj, signal: u32) -> PyResult<Vec<u8>> {
    let value = a.getattr("sigactions")?.call_method1("get", (signal,))?;
    if value.is_none() {
        return Ok(vec![0; 32]);
    }
    let raw = value.extract::<Vec<u8>>()?;
    let mut data = vec![0; 32];
    let length = raw.len().min(32);
    data[..length].copy_from_slice(&raw[..length]);
    Ok(data)
}

pub fn queue_pending(s: &Obj, a: &Obj, task: &Obj, signal: u32, code: i32) -> PyResult<i64> {
    let pending = task.getattr("signals")?;
    let items = pending.extract::<Vec<(u32, i32)>>()?;
    if signal < 32 && items.iter().any(|(sig, _)| *sig == signal) {
        return Ok(0);
    }
    if items.len() >= 256 {
        return Ok(-11);
    }
    pending.call_method1("append", ((signal, code),))?;
    let _ = (s, a);
    Ok(0)
}

pub fn has_deliverable(s: &Obj, a: &Obj, m: &Obj) -> PyResult<bool> {
    if s.is_none() || !s.getattr("running")?.is_truthy()? {
        return Ok(false);
    }
    let task = s.getattr("current")?;
    if task.is_none() {
        return Ok(false);
    }
    let pending = task.getattr("signals")?;
    if pending.len()? == 0 {
        return Ok(false);
    }
    let mask = a.getattr("sigmask")?.extract::<u64>()?;
    for item in pending.try_iter()? {
        let item = item?;
        let signal: u32 = item.get_item(0)?.extract()?;
        if signal == 0 || signal > 64 {
            continue;
        }
        if signal == 9 || signal == 19 || mask & (1u64 << (signal - 1)) == 0 {
            let _ = m;
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn interruptible_wake(s: &Obj, task: &Obj) -> PyResult<()> {
    let wait = task.getattr("wait")?;
    if wait.is_none() {
        return Ok(());
    }
    let kind = wait.get_item("kind")?;
    if kind.eq("binder")? {
        return Ok(());
    }
    crate::wait::resume(s, task, -4)
}

fn ensure_restorer(a: &Obj, m: &Obj) -> PyResult<u64> {
    let existing: u64 = a.getattr("signal_restorer")?.extract()?;
    if existing != 0 {
        return Ok(existing);
    }
    let address: u64 = m
        .call_method1("mmap_anonymous", (4096u64, 7u64))?
        .extract()?;
    m.call_method1("write", (address, PyBytes::new(m.py(), &RESTORER_CODE)))?;
    a.setattr("signal_restorer", address)?;
    Ok(address)
}

pub fn deliver_pending(s: &Obj, a: &Obj, m: &Obj, task: &Obj) -> PyResult<()> {
    let py = m.py();
    let backend = m.getattr("backend")?;
    loop {
        let pending_obj = task.getattr("signals")?;
        let pending = pending_obj.extract::<Vec<(u32, i32)>>()?;
        if pending.is_empty() {
            return Ok(());
        }
        let mask: u64 = a.getattr("sigmask")?.extract()?;
        let mut chosen: Option<(usize, u32, i32)> = None;
        for (index, (signal, code)) in pending.iter().enumerate() {
            if *signal == 0 || *signal > 64 {
                continue;
            }
            let blocked = mask & (1u64 << (signal - 1)) != 0;
            if *signal != 9 && *signal != 19 && blocked {
                continue;
            }
            if chosen.as_ref().map_or(true, |(_, best, _)| *signal < *best) {
                chosen = Some((index, *signal, *code));
            }
        }
        let Some((index, signal, code)) = chosen else {
            return Ok(());
        };
        if signal == 9 || signal == 19 {
            let name = if signal == 9 { "terminated" } else { "stopped" };
            return Err(ExecutionError::new_err(format!(
                "guest process {name} by signal {signal}"
            )));
        }
        let action = action_bytes(a, signal)?;
        let handler = get_u64(&action, 0);
        let flags = get_u64(&action, 8);
        let sa_restorer = get_u64(&action, 16);
        let sa_mask = get_u64(&action, 24);
        if handler == 1 {
            pending_obj.call_method1("pop", (index,))?;
            continue;
        }
        if handler == 0 {
            if matches!(signal, 17 | 18 | 23 | 28) {
                pending_obj.call_method1("pop", (index,))?;
                continue;
            }
            return Err(ExecutionError::new_err(format!(
                "guest process terminated by signal {signal}"
            )));
        }
        if !contains(m, handler, 4, 4)? {
            return Err(ExecutionError::new_err(format!(
                "signal {signal} handler {handler:#x} is not executable"
            )));
        }

        let mut regs = [0u64; 31];
        for (index, slot) in regs.iter_mut().enumerate() {
            *slot = m.call_method1("reg", (index,))?.extract::<u64>()?;
        }
        let old_sp = backend_read(m, REG_SP)?;
        let old_pc = backend_read(m, REG_PC)?;
        let old_pstate = backend_read(m, REG_PSTATE)?;
        let fpsr = backend_read(m, REG_FPSR)? as u32;
        let fpcr = backend_read(m, REG_FPCR)? as u32;
        let mut vectors = [0u128; 32];
        for (index, slot) in vectors.iter_mut().enumerate() {
            *slot = backend
                .call_method1("reg_read", (REG_Q0 + index as u32,))?
                .extract()?;
        }
        let alt_raw = a.getattr("altstack")?;
        let mut altstack = vec![0u8; 24];
        if !alt_raw.is_none() {
            let bytes = alt_raw.extract::<Vec<u8>>()?;
            let length = bytes.len().min(24);
            altstack[..length].copy_from_slice(&bytes[..length]);
        }
        let alt_sp = get_u64(&altstack, 0);
        let alt_flags = i32::from_le_bytes(altstack[8..12].try_into().unwrap());
        let alt_size = get_u64(&altstack, 16);
        let mut stack_top = old_sp;
        if flags & SA_ONSTACK != 0 && alt_sp != 0 && alt_size >= FRAME_TOTAL && alt_flags & 2 == 0 {
            let end = alt_sp.saturating_add(alt_size);
            if !(old_sp >= alt_sp && old_sp <= end) {
                stack_top = end;
            }
        }
        let next_frame = stack_top.saturating_sub(16) & !15u64;
        if next_frame < FRAME_SIZE + 0x1000 {
            return Err(ExecutionError::new_err(
                "signal frame stack pointer underflow",
            ));
        }
        let frame = next_frame - FRAME_SIZE;
        if !contains(m, frame, FRAME_TOTAL, 2)? {
            return Err(ExecutionError::new_err(
                "signal frame does not fit writable guest stack",
            ));
        }
        let restorer = if flags & SA_RESTORER != 0 && sa_restorer != 0 {
            sa_restorer
        } else {
            ensure_restorer(a, m)?
        };
        let mut bytes = vec![0u8; FRAME_TOTAL as usize];
        put_u32(&mut bytes, 0, signal);
        put_u32(&mut bytes, 8, code as u32);
        put_u32(&mut bytes, 16, a.getattr("pid")?.extract::<u32>()?);
        put_u32(&mut bytes, 20, a.getattr("uid")?.extract::<u32>()?);
        bytes[UC_STACK_OFFSET..UC_STACK_OFFSET + 24].copy_from_slice(&altstack);
        put_u64(&mut bytes, UC_SIGMASK_OFFSET, mask);
        put_u64(&mut bytes, UC_MCONTEXT_OFFSET, 0);
        for (index, value) in regs.iter().enumerate() {
            put_u64(&mut bytes, MC_REGS_OFFSET + index * 8, *value);
        }
        put_u64(&mut bytes, MC_SP_OFFSET, old_sp);
        put_u64(&mut bytes, MC_PC_OFFSET, old_pc);
        put_u64(&mut bytes, MC_PSTATE_OFFSET, old_pstate);
        put_u32(&mut bytes, FPSIMD_OFFSET, FPSIMD_MAGIC);
        put_u32(&mut bytes, FPSIMD_OFFSET + 4, FPSIMD_SIZE);
        put_u32(&mut bytes, FPSIMD_OFFSET + 8, fpsr);
        put_u32(&mut bytes, FPSIMD_OFFSET + 12, fpcr);
        for (index, value) in vectors.iter().enumerate() {
            let offset = FPSIMD_OFFSET + 16 + index * 16;
            bytes[offset..offset + 16].copy_from_slice(&value.to_le_bytes());
        }
        put_u64(&mut bytes, FRAME_SIZE as usize, regs[29]);
        put_u64(&mut bytes, FRAME_SIZE as usize + 8, regs[30]);
        m.call_method1("write", (frame, PyBytes::new(py, &bytes)))?;

        pending_obj.call_method1("pop", (index,))?;
        let mut new_mask = mask | sa_mask;
        if flags & SA_NODEFER == 0 {
            new_mask |= 1u64 << (signal - 1);
        }
        new_mask &= !((1u64 << 8) | (1u64 << 18));
        a.setattr("sigmask", new_mask)?;
        task.setattr("sigmask", new_mask)?;
        if flags & SA_RESETHAND != 0 {
            a.getattr("sigactions")?
                .set_item(signal, PyBytes::new(py, &[0u8; 32]))?;
        }
        m.call_method1("set_reg", (0u32, signal as u64))?;
        if flags & SA_SIGINFO != 0 {
            m.call_method1("set_reg", (1u32, frame))?;
            m.call_method1("set_reg", (2u32, frame + 128))?;
        }
        m.call_method1("set_reg", (29u32, next_frame))?;
        m.call_method1("set_reg", (30u32, restorer))?;
        backend_write(m, REG_SP, frame)?;
        backend_write(m, REG_PC, handler)?;
        let fields = PyDict::new(py);
        fields.set_item("signum", signal)?;
        fields.set_item("code", code)?;
        fields.set_item("handler", format!("{handler:#x}"))?;
        fields.set_item("frame", format!("{frame:#x}"))?;
        fields.set_item("siginfo", flags & SA_SIGINFO != 0)?;
        m.call_method("substitute", ("signal-delivered",), Some(&fields))?;
        let _ = s;
        return Ok(());
    }
}

pub fn sigreturn(s: &Obj, a: &Obj, m: &Obj) -> PyResult<i64> {
    if a.getattr("scheduler")?.is_none()
        || !a.getattr("scheduler")?.getattr("running")?.is_truthy()?
    {
        return Err(Unsupported::new_err(
            "rt_sigreturn requires an active task scheduler",
        ));
    }
    let sp = backend_read(m, REG_SP)?;
    if sp & 15 != 0 || !contains(m, sp, FRAME_SIZE, 1)? {
        return Err(ExecutionError::new_err("invalid rt_sigreturn frame"));
    }
    let raw = m
        .call_method1("read", (sp, FRAME_SIZE))?
        .extract::<Vec<u8>>()?;
    let mut regs = [0u64; 31];
    for (index, slot) in regs.iter_mut().enumerate() {
        *slot = get_u64(&raw, MC_REGS_OFFSET + index * 8);
    }
    let new_sp = get_u64(&raw, MC_SP_OFFSET);
    let new_pc = get_u64(&raw, MC_PC_OFFSET);
    let new_pstate = get_u64(&raw, MC_PSTATE_OFFSET);
    if new_pc == 0 || new_pc % 4 != 0 || !contains(m, new_pc, 4, 4)? {
        return Err(ExecutionError::new_err(
            "rt_sigreturn restored a non-executable pc",
        ));
    }
    let magic = get_u32(&raw, FPSIMD_OFFSET);
    let size = get_u32(&raw, FPSIMD_OFFSET + 4);
    if magic != 0 && (magic != FPSIMD_MAGIC || size != FPSIMD_SIZE) {
        return Err(ExecutionError::new_err(
            "invalid FPSIMD context in rt_sigreturn frame",
        ));
    }
    let fpsr = get_u32(&raw, FPSIMD_OFFSET + 8);
    let fpcr = get_u32(&raw, FPSIMD_OFFSET + 12);
    let mut vectors = [0u128; 32];
    for (index, slot) in vectors.iter_mut().enumerate() {
        let offset = FPSIMD_OFFSET + 16 + index * 16;
        *slot = u128::from_le_bytes(raw[offset..offset + 16].try_into().unwrap());
    }
    let new_mask = get_u64(&raw, UC_SIGMASK_OFFSET);
    let altstack = raw[UC_STACK_OFFSET..UC_STACK_OFFSET + 24].to_vec();
    a.setattr("sigmask", new_mask)?;
    a.setattr("altstack", PyBytes::new(m.py(), &altstack))?;
    let state = PyDict::new(m.py());
    state.set_item("regs", PyList::new(m.py(), regs)?)?;
    state.set_item("sp", new_sp)?;
    state.set_item("pc", new_pc)?;
    state.set_item("pstate", new_pstate)?;
    state.set_item("fpsr", fpsr)?;
    state.set_item("fpcr", fpcr)?;
    state.set_item("vectors", PyList::new(m.py(), vectors)?)?;
    state.set_item("restore_fp", magic == FPSIMD_MAGIC)?;
    let task = a.getattr("scheduler")?.getattr("current")?;
    task.setattr("sigreturn_state", state)?;
    a.getattr("scheduler")?.setattr("action", "sigreturn")?;
    m.getattr("backend")?.call_method0("emu_stop")?;
    let _ = s;
    Ok(0)
}

pub fn apply_sigreturn(m: &Obj, task: &Obj) -> PyResult<()> {
    let py = m.py();
    let state = task.getattr("sigreturn_state")?;
    if state.is_none() {
        return Err(ExecutionError::new_err(
            "scheduler entered signal return without a frame",
        ));
    }
    task.setattr("sigreturn_state", py.None())?;
    let regs = state.get_item("regs")?.extract::<Vec<u64>>()?;
    if regs.len() != 31 {
        return Err(ExecutionError::new_err("invalid saved signal registers"));
    }
    for (index, value) in regs.iter().enumerate() {
        m.call_method1("set_reg", (index, *value))?;
    }
    let backend = m.getattr("backend")?;
    backend_write(m, REG_SP, state.get_item("sp")?.extract()?)?;
    backend_write(m, REG_PC, state.get_item("pc")?.extract()?)?;
    backend_write(m, REG_PSTATE, state.get_item("pstate")?.extract()?)?;
    if state.get_item("restore_fp")?.is_truthy()? {
        backend_write(
            m,
            REG_FPSR,
            state.get_item("fpsr")?.extract::<u32>()? as u64,
        )?;
        backend_write(
            m,
            REG_FPCR,
            state.get_item("fpcr")?.extract::<u32>()? as u64,
        )?;
        let vectors = state.get_item("vectors")?.extract::<Vec<u128>>()?;
        for (index, value) in vectors.iter().enumerate() {
            backend.call_method1("reg_write", (REG_Q0 + index as u32, *value))?;
        }
    }
    m.call_method("substitute", ("signal-returned",), None)?;
    let _ = backend;
    Ok(())
}
