# Rust 宿主内核

ARM64 客体在 Unicorn 中执行。每个 Android 进程持有自己的 Rust `Kernel`，通过 PyO3 接入 CPython。客体 `svc` 和 bionic 的 `syscall` 导入都进入 `syscall.rs`，分别按原始负 errno 和 libc 的线程局部 errno 返回。没有 Python 内核回退路径。

这里实现的是 Linux ARM64 用户态 ABI 的一个子集。运行时不启动 Linux 内核镜像。真实 API 33 的 ART、Framework、bionic 和原生 Looper 继续在客体执行。

## 实现范围

| Rust 源文件 | 内核职责 | 宿主适配 |
|---|---|---|
| `syscall.rs`、`process.rs` | 寄存器解码、错误返回、资源限制、进程控制、同进程内存向量读写和向量写入 | 提供可重放的熵、时钟、日志和设备数据 |
| `context.rs`、`scheduler.rs`、`wait.rs`、`signal.rs` | clone、寄存器上下文切换、运行队列、futex、信号排队/异步帧投递与 `rt_sigreturn`、虚拟时钟 | 保存线程记录，接入 Unicorn、动态 TLS、设备回调、备用栈和跨进程条件变量 |
| `io.rs`、`file_io.rs`、`transport.rs`、`vfs.rs` | 描述符、dup/dup3、读写偏移、管道、离线/显式宿主套接字、DNS 代理、eventfd、poll/ppoll/pselect6/epoll、memfd/statx/pwrite64/close_range、文件和目录状态 | 解析 Android 特殊路径，提供文件元数据、设备读写、日志端点和显式宿主网络后端 |
| `memory.rs`、`mapping.rs`、`ashmem.rs` | 虚拟地址区间、共享页、映射权限、mremap 决策、ashmem ioctl | 将页绑定到 Unicorn，执行文件填充、写回和回滚 |
| `binder.rs` | ioctl 参数、命令流、句柄、引用、分配器、事务队列、同步调用栈和死亡通知 | 处理 Parcel、跨进程对象和 FD 转移，调用系统服务 |

线程按指令预算轮转。阻塞时先保存 CPU 上下文，其他线程仍可继续运行。可运行队列为空时才推进虚拟时间。同一时间点的设备事件先于 epoll 超时处理。显式开启 `host_network` 后，套接字数据和 DNS 代理由 Python 宿主适配器持有真实非阻塞套接字，Rust 内核负责系统调用 ABI、错误码、缓冲区和等待状态；宿主就绪事件由调度器选择超时并唤醒客体线程。信号在系统调用或调度边界按 ARM64 内核 `rt_sigframe` 布局投递：保存 `siginfo_t`、`ucontext_t`（通用寄存器、PSTATE、FPSIMD、掩码和备用栈），返回地址指向恢复跳板，`rt_sigreturn` 校验帧后恢复寄存器并交还调度器。打开和关闭描述符仍需要 Android 路径解析、Binder 进程回收和共享映射写回等宿主适配。Parcel 编解码和系统服务对象继续位于 Python 与客体 Framework 边界。

## 构建与验证

源码构建需要 CPython 3.10 或更高版本、Rust stable 和本机链接器。Windows 使用 MSVC 工具链及 Windows SDK。首次编译需要访问 crates.io 或预先缓存 `Cargo.lock` 中的依赖。源码运行时，首次加载会执行 `cargo build --release --locked`，按平台和源码摘要在 `target/host/` 下缓存加载副本。安装 wheel 时直接加载其中的 `stonemu.kernel._kernel`。

```powershell
cargo test --locked --manifest-path stonemu/native/kernel_core/Cargo.toml
python -m stonemu doctor
python -m unittest stonemu.tests.test_native_threads stonemu.tests.test_native_core
python -m stonemu.verify
python -m pip wheel . --no-deps --wheel-dir dist
```

`doctor` 在 Unicorn 中执行 `svc #0`，检查返回 PID 和 Rust 中的系统调用计数。ART 报告的 `kernel.syscalls` 按系统调用号统计次数。新增系统调用行为测试应使用客体 ARM64 指令或 bionic 导出函数，覆盖寄存器、指针校验和返回值编码。

## C 接口

共享库还导出 `include/stonemu_kernel_core.h` 中的 ABI 1。该接口用于宿主独立调用，使用真实时间等待，和客体虚拟时钟隔离。句柄只能交还给同一库实例。销毁核心会中断等待者。写 futex 值后需显式调用 wake。
