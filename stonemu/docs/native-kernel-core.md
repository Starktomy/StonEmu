# Rust 宿主内核

ARM64 客体在 Unicorn 中执行，宿主扩展通过 PyO3 接入 CPython。直接运行源码时，首次导入会用 Cargo 编译锁定的依赖，后续运行复用当前构建。安装 wheel 时直接加载其中的 `stonemu.kernel._kernel`。没有 Python 内核回退路径。

## 构建与验证

需要 CPython 3.10 以上版本、Rust stable 和本机链接器。Windows 使用 MSVC 工具链及 Windows SDK。首次编译需要访问 crates.io 或预先缓存 `Cargo.lock` 中的依赖。

```powershell
cargo test --locked --manifest-path stonemu/native/kernel_core/Cargo.toml
python -m unittest stonemu.tests.test_native_threads stonemu.tests.test_native_core
python -m pip wheel . --no-deps --wheel-dir dist
```

每个客体进程独立持有运行队列。Rust 管理可运行线程、futex FIFO、位集唤醒、重排和虚拟时钟截止时间。Unicorn 停在系统调用边界后由宿主恢复相应线程的寄存器。阻塞客体线程不需要阻塞执行该进程的宿主线程。

## C 接口

共享库还导出 `include/stonemu_kernel_core.h` 中的 ABI 1。该接口用于宿主独立调用，使用真实时间等待，和客体虚拟时钟隔离。句柄只能交还给同一库实例。销毁核心会中断等待者。写 futex 值后需显式调用 wake。
