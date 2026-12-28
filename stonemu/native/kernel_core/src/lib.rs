//! Host kernel for StonEMU. The Python extension uses guest virtual clocks
//! and Unicorn CPU contexts. The standalone ABI below uses host time.

use pyo3::prelude::*;

mod ashmem;
mod binder;
mod context;
mod file_io;
mod io;
mod mapping;
mod memory;
mod process;
mod scheduler;
mod signal;
mod syscall;
mod transport;
mod vfs;
mod wait;

#[pymodule]
fn _kernel(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<scheduler::RunQueue>()?;
    m.add_function(wrap_pyfunction!(context::run_tasks, m)?)?;
    m.add_function(wrap_pyfunction!(wait::wake, m)?)?;
    m.add_function(wrap_pyfunction!(wait::wake_timers, m)?)?;
    m.add_function(wrap_pyfunction!(wait::resume, m)?)?;
    m.add_function(wrap_pyfunction!(wait::wait_binder, m)?)?;
    m.add_function(wrap_pyfunction!(transport::retry_io_wait, m)?)?;
    m.add_function(wrap_pyfunction!(io::retry_poll_wait, m)?)?;
    m.add_function(wrap_pyfunction!(io::retry_select_wait, m)?)?;
    io::register(m)?;
    binder::register(m)?;
    memory::register(m)?;
    vfs::register(m)?;
    m.add_function(wrap_pyfunction!(file_io::statfs, m)?)?;
    m.add_function(wrap_pyfunction!(file_io::fstatfs, m)?)?;
    m.add_function(wrap_pyfunction!(file_io::stat_path, m)?)?;
    m.add_function(wrap_pyfunction!(file_io::read, m)?)?;
    m.add_function(wrap_pyfunction!(file_io::write, m)?)?;
    m.add_function(wrap_pyfunction!(file_io::open, m)?)?;
    m.add_function(wrap_pyfunction!(file_io::close, m)?)?;
    m.add_function(wrap_pyfunction!(file_io::getdents, m)?)?;
    m.add_function(wrap_pyfunction!(file_io::fstat, m)?)?;
    m.add_function(wrap_pyfunction!(file_io::access, m)?)?;
    m.add_function(wrap_pyfunction!(file_io::readlink, m)?)?;
    m.add_class::<syscall::Kernel>()?;
    Ok(())
}

use std::collections::{HashMap, VecDeque};
use std::ptr;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Condvar, LazyLock, Mutex, MutexGuard,
};
use std::time::{Duration, Instant};

const EAGAIN: i32 = 11;
const EBADF: i32 = 9;
const EEXIST: i32 = 17;
const EINTR: i32 = 4;
const EINVAL: i32 = 22;
const ENOENT: i32 = 2;
const ENOMEM: i32 = 12;
const ENOSPC: i32 = 28;
const ETIMEDOUT: i32 = 110;

const EPOLL_CTL_ADD: u32 = 1;
const EPOLL_CTL_DEL: u32 = 2;
const EPOLL_CTL_MOD: u32 = 3;
const MAX_PAGE_SIZE: usize = 64 * 1024 * 1024;

/// Stable event record copied by `stonemu_kernel_epoll_wait`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StonemuKernelEvent {
    pub fd: i32,
    pub events: u32,
    pub data: u64,
}

struct OpenFileDescription {
    kind: u32,
    flags: u32,
    offset: u64,
}

struct Page {
    bytes: Vec<u8>,
    refs: u32,
}

#[derive(Clone, Copy)]
struct Watch {
    events: u32,
    data: u64,
}

struct State {
    closed: bool,
    next_fd: i32,
    next_page: u64,
    files: HashMap<i32, Arc<Mutex<OpenFileDescription>>>,
    pages: HashMap<u64, Page>,
    futex_values: HashMap<u64, u32>,
    futex_waiters: HashMap<u64, VecDeque<Arc<()>>>,
    watches: HashMap<i32, Watch>,
    ready: VecDeque<StonemuKernelEvent>,
}

impl State {
    fn new() -> Self {
        Self {
            closed: false,
            next_fd: 3,
            next_page: 1,
            files: HashMap::new(),
            pages: HashMap::new(),
            futex_values: HashMap::new(),
            futex_waiters: HashMap::new(),
            watches: HashMap::new(),
            ready: VecDeque::new(),
        }
    }
}

/// Opaque synchronization and resource state shared by the guest adapters.
pub struct StonemuKernelCore {
    state: Mutex<State>,
    wake: Condvar,
}

impl StonemuKernelCore {
    fn new() -> Self {
        Self {
            state: Mutex::new(State::new()),
            wake: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        self.wake.notify_all();
    }

    fn alloc_fd(&self, file: Arc<Mutex<OpenFileDescription>>) -> i32 {
        let mut state = self.lock();
        let start = state.next_fd.max(3);
        let mut fd = start;
        while state.files.contains_key(&fd) {
            fd = match fd.checked_add(1) {
                Some(value) => value,
                None => return -ENOSPC,
            };
            if fd == start {
                return -ENOSPC;
            }
        }
        state.next_fd = fd.saturating_add(1);
        state.files.insert(fd, file);
        fd
    }

    fn open_file(&self, kind: u32, flags: u32) -> i32 {
        self.alloc_fd(Arc::new(Mutex::new(OpenFileDescription {
            kind,
            flags,
            offset: 0,
        })))
    }

    fn duplicate_file(&self, fd: i32) -> i32 {
        let file = {
            let state = self.lock();
            match state.files.get(&fd) {
                Some(file) => Arc::clone(file),
                None => return -EBADF,
            }
        };
        self.alloc_fd(file)
    }

    fn close_file(&self, fd: i32) -> i32 {
        let mut state = self.lock();
        if state.files.remove(&fd).is_none() {
            return -EBADF;
        }
        0
    }

    fn file_info(&self, fd: i32) -> Result<Arc<Mutex<OpenFileDescription>>, i32> {
        let state = self.lock();
        state.files.get(&fd).cloned().ok_or(-EBADF)
    }

    fn page_alloc(&self, size: usize) -> u64 {
        if size == 0 || size > MAX_PAGE_SIZE {
            return 0;
        }
        let mut state = self.lock();
        let id = state.next_page;
        state.next_page = match id.checked_add(1) {
            Some(value) => value,
            None => return 0,
        };
        state.pages.insert(
            id,
            Page {
                bytes: vec![0; size],
                refs: 1,
            },
        );
        id
    }

    fn page_retain(&self, page: u64) -> i32 {
        let mut state = self.lock();
        let entry = match state.pages.get_mut(&page) {
            Some(entry) => entry,
            None => return -ENOENT,
        };
        entry.refs = match entry.refs.checked_add(1) {
            Some(value) => value,
            None => return -ENOMEM,
        };
        0
    }

    fn page_release(&self, page: u64) -> i32 {
        let mut state = self.lock();
        let entry = match state.pages.get_mut(&page) {
            Some(entry) => entry,
            None => return -ENOENT,
        };
        entry.refs -= 1;
        if entry.refs == 0 {
            state.pages.remove(&page);
        }
        0
    }

    fn page_refs(&self, page: u64) -> i32 {
        let state = self.lock();
        state
            .pages
            .get(&page)
            .map(|entry| entry.refs as i32)
            .unwrap_or(-ENOENT)
    }

    fn page_len(&self, page: u64) -> i32 {
        let state = self.lock();
        state
            .pages
            .get(&page)
            .map(|entry| entry.bytes.len() as i32)
            .unwrap_or(-ENOENT)
    }

    fn page_write(&self, page: u64, offset: usize, data: *const u8, len: usize) -> i32 {
        if len != 0 && data.is_null() {
            return -EINVAL;
        }
        let mut state = self.lock();
        let entry = match state.pages.get_mut(&page) {
            Some(entry) => entry,
            None => return -ENOENT,
        };
        let end = match offset.checked_add(len) {
            Some(value) => value,
            None => return -EINVAL,
        };
        if end > entry.bytes.len() {
            return -EINVAL;
        }
        if len != 0 {
            // The caller owns the input buffer for the duration of this ABI call.
            let source = unsafe { std::slice::from_raw_parts(data, len) };
            entry.bytes[offset..end].copy_from_slice(source);
        }
        len as i32
    }

    fn page_read(&self, page: u64, offset: usize, data: *mut u8, len: usize) -> i32 {
        if len != 0 && data.is_null() {
            return -EINVAL;
        }
        let state = self.lock();
        let entry = match state.pages.get(&page) {
            Some(entry) => entry,
            None => return -ENOENT,
        };
        let end = match offset.checked_add(len) {
            Some(value) => value,
            None => return -EINVAL,
        };
        if end > entry.bytes.len() {
            return -EINVAL;
        }
        if len != 0 {
            // The caller owns the output buffer and must provide writable memory.
            let target = unsafe { std::slice::from_raw_parts_mut(data, len) };
            target.copy_from_slice(&entry.bytes[offset..end]);
        }
        len as i32
    }

    fn futex_store(&self, key: u64, value: u32) -> i32 {
        let mut state = self.lock();
        state.futex_values.insert(key, value);
        // A store alone never wakes a Linux futex waiter.
        0
    }

    fn futex_wait(&self, key: u64, expected: u32, timeout_ms: u64) -> i32 {
        let mut state = self.lock();
        if state.closed {
            return -EINTR;
        }
        if state.futex_values.get(&key).copied().unwrap_or(0) != expected {
            return -EAGAIN;
        }
        let ticket = Arc::new(());
        state
            .futex_waiters
            .entry(key)
            .or_default()
            .push_back(ticket.clone());
        let start = Instant::now();
        loop {
            let queued = state
                .futex_waiters
                .get(&key)
                .is_some_and(|q| q.iter().any(|t| Arc::ptr_eq(&ticket, t)));
            if !queued {
                return 0;
            }
            let remaining = Duration::from_millis(timeout_ms).saturating_sub(start.elapsed());
            if state.closed || remaining.is_zero() {
                if let Some(q) = state.futex_waiters.get_mut(&key) {
                    q.retain(|t| !Arc::ptr_eq(t, &ticket));
                    if q.is_empty() {
                        state.futex_waiters.remove(&key);
                    }
                }
                return if state.closed { -EINTR } else { -ETIMEDOUT };
            }
            state = self
                .wake
                .wait_timeout(state, remaining.min(Duration::from_secs(86400)))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn futex_wake(&self, key: u64, count: u32) -> u32 {
        let mut state = self.lock();
        let Some(q) = state.futex_waiters.get_mut(&key) else {
            return 0;
        };
        let n = (count as usize).min(q.len());
        q.drain(..n);
        if q.is_empty() {
            state.futex_waiters.remove(&key);
        }
        if n > 0 {
            self.wake.notify_all();
        }
        n as u32
    }

    fn epoll_ctl(&self, operation: u32, fd: i32, events: u32, data: u64) -> i32 {
        let mut state = self.lock();
        match operation {
            EPOLL_CTL_ADD => {
                if state.watches.contains_key(&fd) {
                    return -EEXIST;
                }
                state.watches.insert(fd, Watch { events, data });
            }
            EPOLL_CTL_MOD => {
                let watch = match state.watches.get_mut(&fd) {
                    Some(watch) => watch,
                    None => return -ENOENT,
                };
                *watch = Watch { events, data };
            }
            EPOLL_CTL_DEL => {
                if state.watches.remove(&fd).is_none() {
                    return -ENOENT;
                }
                state.ready.retain(|event| event.fd != fd);
            }
            _ => return -EINVAL,
        }
        self.wake.notify_all();
        0
    }

    fn epoll_ready(&self, fd: i32, events: u32) -> i32 {
        let mut state = self.lock();
        let watch = match state.watches.get(&fd).copied() {
            Some(watch) => watch,
            None => return -ENOENT,
        };
        let active = events & watch.events;
        if active == 0 {
            return 0;
        }
        if let Some(event) = state.ready.iter_mut().find(|event| event.fd == fd) {
            event.events |= active;
        } else {
            state.ready.push_back(StonemuKernelEvent {
                fd,
                events: active,
                data: watch.data,
            });
        }
        self.wake.notify_all();
        0
    }

    fn epoll_wait(
        &self,
        output: *mut StonemuKernelEvent,
        max_events: usize,
        timeout_ms: u64,
    ) -> i32 {
        if output.is_null() || max_events == 0 {
            return -EINVAL;
        }
        let mut state = self.lock();
        if state.closed {
            return -EINTR;
        }
        let deadline = if timeout_ms == u64::MAX {
            None
        } else {
            Instant::now().checked_add(Duration::from_millis(timeout_ms))
        };
        while state.ready.is_empty() {
            if state.closed {
                return -EINTR;
            }
            match deadline {
                None => {
                    state = self
                        .wake
                        .wait(state)
                        .unwrap_or_else(|error| error.into_inner());
                }
                Some(deadline) => {
                    if timeout_ms == 0 {
                        return -EAGAIN;
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return -ETIMEDOUT;
                    }
                    let (next, status) = self
                        .wake
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(|error| error.into_inner());
                    state = next;
                    if status.timed_out() && state.ready.is_empty() {
                        return -ETIMEDOUT;
                    }
                }
            }
        }
        if state.closed {
            return -EINTR;
        }
        let count = max_events.min(state.ready.len());
        for index in 0..count {
            let event = state.ready.pop_front().expect("ready length checked");
            unsafe { ptr::write(output.add(index), event) };
        }
        count as i32
    }

    fn epoll_pending(&self) -> i32 {
        self.lock().ready.len() as i32
    }
}

// Never dereference an ABI token. An in-flight call retains its own Arc even
// if a concurrent destroy removes the token and interrupts blocked waiters.
static HANDLES: LazyLock<Mutex<HashMap<usize, Arc<StonemuKernelCore>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT: AtomicUsize = AtomicUsize::new(1);

fn core(token: *mut StonemuKernelCore) -> Result<Arc<StonemuKernelCore>, i32> {
    HANDLES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&(token as usize))
        .cloned()
        .ok_or(-EINVAL)
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_core_abi_version() -> u32 {
    1
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_core_create() -> *mut StonemuKernelCore {
    #[allow(deprecated)] // Rust versions predating AtomicUsize::try_update
    let Ok(id) = NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1)) else {
        return ptr::null_mut();
    };
    HANDLES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id, Arc::new(StonemuKernelCore::new()));
    id as *mut StonemuKernelCore
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_core_destroy(core: *mut StonemuKernelCore) {
    let instance = HANDLES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(core as usize));
    if let Some(instance) = instance {
        instance.close();
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_fd_open(
    core: *mut StonemuKernelCore,
    kind: u32,
    flags: u32,
) -> i32 {
    match self::core(core) {
        Ok(core) => core.open_file(kind, flags),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_fd_dup(core: *mut StonemuKernelCore, fd: i32) -> i32 {
    match self::core(core) {
        Ok(core) => core.duplicate_file(fd),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_fd_close(core: *mut StonemuKernelCore, fd: i32) -> i32 {
    match self::core(core) {
        Ok(core) => core.close_file(fd),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_fd_get_offset(core: *mut StonemuKernelCore, fd: i32) -> i64 {
    let core = match self::core(core) {
        Ok(core) => core,
        Err(error) => return error as i64,
    };
    let file = match core.file_info(fd) {
        Ok(file) => file,
        Err(error) => return error as i64,
    };
    let offset = file
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .offset;
    offset as i64
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_fd_set_offset(
    core: *mut StonemuKernelCore,
    fd: i32,
    offset: u64,
) -> i32 {
    let core = match self::core(core) {
        Ok(core) => core,
        Err(error) => return error,
    };
    let file = match core.file_info(fd) {
        Ok(file) => file,
        Err(error) => return error,
    };
    file.lock()
        .unwrap_or_else(|error| error.into_inner())
        .offset = offset;
    0
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_fd_get_kind(core: *mut StonemuKernelCore, fd: i32) -> i32 {
    let core = match self::core(core) {
        Ok(core) => core,
        Err(error) => return error,
    };
    let file = match core.file_info(fd) {
        Ok(file) => file,
        Err(error) => return error,
    };
    let kind = file.lock().unwrap_or_else(|error| error.into_inner()).kind;
    kind as i32
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_fd_get_flags(core: *mut StonemuKernelCore, fd: i32) -> i32 {
    let core = match self::core(core) {
        Ok(core) => core,
        Err(error) => return error,
    };
    let file = match core.file_info(fd) {
        Ok(file) => file,
        Err(error) => return error,
    };
    let flags = file.lock().unwrap_or_else(|error| error.into_inner()).flags;
    flags as i32
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_page_alloc(core: *mut StonemuKernelCore, size: usize) -> u64 {
    match self::core(core) {
        Ok(core) => core.page_alloc(size),
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_page_retain(core: *mut StonemuKernelCore, page: u64) -> i32 {
    match self::core(core) {
        Ok(core) => core.page_retain(page),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_page_release(core: *mut StonemuKernelCore, page: u64) -> i32 {
    match self::core(core) {
        Ok(core) => core.page_release(page),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_page_refs(core: *mut StonemuKernelCore, page: u64) -> i32 {
    match self::core(core) {
        Ok(core) => core.page_refs(page),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_page_len(core: *mut StonemuKernelCore, page: u64) -> i32 {
    match self::core(core) {
        Ok(core) => core.page_len(page),
        Err(error) => error,
    }
}

/// # Safety
/// For nonzero length, a non-null data pointer must be readable for len bytes.
#[no_mangle]
pub unsafe extern "C" fn stonemu_kernel_page_write(
    core: *mut StonemuKernelCore,
    page: u64,
    offset: usize,
    data: *const u8,
    len: usize,
) -> i32 {
    match self::core(core) {
        Ok(core) => core.page_write(page, offset, data, len),
        Err(error) => error,
    }
}

/// # Safety
/// For nonzero length, a non-null data pointer must be writable for len bytes.
#[no_mangle]
pub unsafe extern "C" fn stonemu_kernel_page_read(
    core: *mut StonemuKernelCore,
    page: u64,
    offset: usize,
    data: *mut u8,
    len: usize,
) -> i32 {
    match self::core(core) {
        Ok(core) => core.page_read(page, offset, data, len),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_futex_store(
    core: *mut StonemuKernelCore,
    key: u64,
    value: u32,
) -> i32 {
    match self::core(core) {
        Ok(core) => core.futex_store(key, value),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_futex_wait(
    core: *mut StonemuKernelCore,
    key: u64,
    expected: u32,
    timeout_ms: u64,
) -> i32 {
    match self::core(core) {
        Ok(core) => core.futex_wait(key, expected, timeout_ms),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_futex_wake(
    core: *mut StonemuKernelCore,
    key: u64,
    count: u32,
) -> u32 {
    match self::core(core) {
        Ok(core) => core.futex_wake(key, count),
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_epoll_ctl(
    core: *mut StonemuKernelCore,
    operation: u32,
    fd: i32,
    events: u32,
    data: u64,
) -> i32 {
    match self::core(core) {
        Ok(core) => core.epoll_ctl(operation, fd, events, data),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_epoll_ready(
    core: *mut StonemuKernelCore,
    fd: i32,
    events: u32,
) -> i32 {
    match self::core(core) {
        Ok(core) => core.epoll_ready(fd, events),
        Err(error) => error,
    }
}

/// # Safety
/// A non-null output must be aligned and writable for max_events event records.
#[no_mangle]
pub unsafe extern "C" fn stonemu_kernel_epoll_wait(
    core: *mut StonemuKernelCore,
    output: *mut StonemuKernelEvent,
    max_events: usize,
    timeout_ms: u64,
) -> i32 {
    match self::core(core) {
        Ok(core) => core.epoll_wait(output, max_events, timeout_ms),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "C" fn stonemu_kernel_epoll_pending(core: *mut StonemuKernelCore) -> i32 {
    match self::core(core) {
        Ok(core) => core.epoll_pending(),
        Err(error) => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;

    #[test]
    fn duplicated_descriptors_share_open_file_offset() {
        let core = StonemuKernelCore::new();
        let first = core.open_file(7, 3);
        let second = core.duplicate_file(first);
        assert!(first >= 3 && second >= 3 && first != second);
        assert_eq!(core.file_info(first).unwrap().lock().unwrap().kind, 7);
        assert_eq!(core.file_info(second).unwrap().lock().unwrap().flags, 3);
        assert_eq!(core.close_file(first), 0);
        assert_eq!(core.file_info(second).unwrap().lock().unwrap().offset, 0);
        assert_eq!(core.close_file(second), 0);
        assert_eq!(core.close_file(second), -EBADF);
    }

    #[test]
    fn page_reference_and_bounds_are_enforced() {
        let core = StonemuKernelCore::new();
        let page = core.page_alloc(16);
        assert_ne!(page, 0);
        assert_eq!(core.page_refs(page), 1);
        assert_eq!(core.page_retain(page), 0);
        assert_eq!(core.page_refs(page), 2);
        let bytes = [1u8, 2, 3, 4];
        assert_eq!(core.page_write(page, 4, bytes.as_ptr(), bytes.len()), 4);
        let mut output = [0u8; 4];
        assert_eq!(
            core.page_read(page, 4, output.as_mut_ptr(), output.len()),
            4
        );
        assert_eq!(output, bytes);
        assert_eq!(
            core.page_read(page, 15, output.as_mut_ptr(), output.len()),
            -EINVAL
        );
        assert_eq!(core.page_release(page), 0);
        assert_eq!(core.page_release(page), 0);
        assert_eq!(core.page_refs(page), -ENOENT);
    }

    #[test]
    fn futex_wait_wake_and_epoll_queue_are_wakeable() {
        let core = Arc::new(StonemuKernelCore::new());
        let waiter = Arc::clone(&core);
        let (sender, receiver) = mpsc::channel();
        assert_eq!(core.futex_store(0x44, 1), 0);
        let join = thread::spawn(move || sender.send(waiter.futex_wait(0x44, 1, 5_000)).unwrap());
        while !core.lock().futex_waiters.contains_key(&0x44) {
            assert!(!join.is_finished());
            thread::yield_now();
        }
        assert_eq!(core.futex_store(0x44, 2), 0);
        assert_eq!(core.futex_wake(0x44, 0), 0);
        assert_eq!(core.futex_wake(0x44, 1), 1);
        assert_eq!(core.futex_wake(0x44, 1), 0);
        assert_eq!(receiver.recv().unwrap(), 0);
        join.join().unwrap();

        assert_eq!(core.epoll_ctl(EPOLL_CTL_ADD, 9, 0x1, 0x1234), 0);
        assert_eq!(core.epoll_ready(9, 0x1), 0);
        let mut events = [StonemuKernelEvent::default(); 2];
        assert_eq!(core.epoll_wait(events.as_mut_ptr(), 2, 0), 1);
        assert_eq!(
            events[0],
            StonemuKernelEvent {
                fd: 9,
                events: 1,
                data: 0x1234
            }
        );
        assert_eq!(core.epoll_wait(events.as_mut_ptr(), 2, 0), -EAGAIN);
    }
}
