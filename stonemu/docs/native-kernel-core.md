# Rust 常驻内核核心

`stonemu/native/kernel_core` 是宿主侧的 Rust `cdylib`。第一阶段只承载资源生命周期和阻塞原语，Unicorn、JNI、ART 与 Android Framework 仍由 Python 调度。这样可以先替换高并发、易产生竞态的部分，再逐步迁移系统调用实现。

## 当前能力

- 页对象分配、引用计数、边界检查和字节读写
- open-file description 与 FD 表，`dup` 共享文件偏移
- futex 值、等待、唤醒和超时
- epoll watch、就绪队列和超时等待
- 统一负 errno 返回值
- 固定宽度 C ABI，Rust 的 `Vec`、`HashMap`、`String` 和 trait 不跨边界

## 构建

在仓库根目录运行：

```powershell
$cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
& $cargo test --manifest-path stonemu/native/kernel_core/Cargo.toml
& $cargo build --manifest-path stonemu/native/kernel_core/Cargo.toml --release
```

Python 适配层位于 `stonemu/kernel/native_core.py`。它只在显式创建 `NativeKernelCore` 时加载动态库，不会改变默认 Python 内核路径。也可以用 `STONEMU_KERNEL_CORE` 指定动态库位置。未构建动态库时会抛出 `KernelCoreUnavailable`，调用方应保留现有 Python 路径。

## 迁移边界

第一批迁移对象是共享 FD、futex 和 epoll 的状态。每个迁移都要用 Python 参考模型做差分，至少比较返回值、errno、资源引用数、内存内容和唤醒顺序。Binder、mremap、VFS 后端和 ART 线程上下文暂不由 Rust 核心直接接管，等 ABI 稳定及跨进程测试完成后再迁移。

## ABI

公开头文件是 `stonemu/native/kernel_core/include/stonemu_kernel_core.h`。`stonemu_kernel_core_abi_version()` 当前返回 `1`。修改结构布局或错误码语义时必须递增 ABI 版本，并保留旧适配层的兼容分支。
