# 分层、严格性与限制

## 地址与身份

- **file offset** 是文件内偏移。
- **ELF VA** 来自 `p_vaddr`、动态表和符号值。在命令/适配文件里 `rva` 指此值，
  并不要求最小 `PT_LOAD` 的 VA 为零。
- **runtime VA** 等于 `load bias + ELF VA`。工作区 `base` 保存 load bias。
- 字节码 VM 的 `offset` / `data_base` 是 **整个 dump 的 file offset**，包含 magic 前缀。

`Elf.file_offset()` 只允许有唯一文件映射的地址。BSS 不能冒充文件字节读取。
ELF 支持无 section header 的动态装载，以 `PT_DYNAMIC` 为准；为兼容真实 Android linker
的读取行为，当 `p_filesz` 小于到首个 `DT_NULL` 的实际表长时，会在所属 `PT_LOAD` 文件
范围内继续扫描到 `DT_NULL` 并记录 `dynamic-table-overrun` 替代（含声明大小、实际大小与
越界条目数）。扫描最多读取 65,536 项。`--strict-elf` 会对初始镜像和后续 `dlopen`
的库一并关闭容错。工作区初始和动态加载的镜像合计最多 256 个。
工件的 SHA256 和长度每次加载重验。适配文件还核对关键函数/解码逻辑的原始字节。

## 文件职责

| 文件 | 职责 |
|---|---|
| `interfaces.py` | `Backend` / `VFSProvider` / `JavaBridge` / `SyscallHandler` / `Profile` / `Debugger` 抽象契约 |
| `mode.py` | 环境 `mode: strict|compat` 解析与常量 |
| `core/backend.py` | `UnicornBackend`：Unicorn 对 `Backend` 契约的实现 |
| `batch.py` | 独立计划的多进程分配、初始化状态复用和可选的 Windows 计时周期请求 |
| `debugger.py` | `ProbeDebugger`：地址探针与调试分派实现 |
| `core/elf.py` | 有界 ELF、动态符号、RELA / APS2 / RELR 解析 |
| `core/loader.py` | `PT_LOAD`、多库符号、重定位、依赖构造函数顺序 |
| `core/machine.py` | Unicorn、内存、堆、ABI 调用、探针、报告、执行上限 |
| `android/memory.py` | 将 Rust 校验过的文件映射提交给 Unicorn，维护文件视图和写回 |
| `android/runtime.py` | 显式 Android/bionic 环境模型，不使用宿主文件或网络；实现 `SyscallHandler` |
| `android/vfs.py` | `MemoryVFS`：`VFSProvider` 的内存虚拟文件系统实现 |
| `android/resolver.py`、`procfs.py` | 动态虚拟文件、设备节点、进程和线程状态 |
| `android/properties.py`、`logcat.py`、`ashmem.py` | 只读属性区、客体日志、ashmem 设备初始状态 |
| `android/events.py`、`binder.py` | Looper、传感器和帧回调、可选 NDK Binder 事务回放 |
| `android/linker.py` | 在客体调用栈上执行延迟装载的 IFUNC 与构造函数 |
| `android/apk.py`、`assets.py` | 基础包与分包索引、NDK 资源句柄 |
| `android/formatting.py` | printf 子集、AAPCS64 GP/FP 变参读取 |
| `android/jni.py` | JNI table、对象/字符串/数组、Java 方法边界、条件参数分派、`call_native` |
| `android/javamodel.py` | 声明式 Java 对象/方法/`when` 条件 schema 与校验 |
| `android/builtin_models.py`、`intents.py`、`preferences.py` | 可选 Java 模型入口、带类型的 Intent 和 Bundle、VFS 偏好文件 |
| `android/java_looper.py`、`java_services.py`、`java_ui.py` | 协作式 Handler、离线系统服务、界面对象和集合 |
| `vm/module.py` | 已知格式 VM 容器、提取、符号/hash 关联和 expanded 候选 |
| `vm/handlers.py` | 分发表候选、已确认表解码、字节签名及步长元数据 |
| `vm/runner.py` | 在真实原生 handlers 间运行 VM；不克隆 Python opcode 语义 |
| `profile.py` | 加载并校验外部提供的、绑定 ELF 哈希的构建适配文件 |
| `snapshot.py` | 快照准备、恢复、capture API 和旧 manifest 转换 |
| `workspace.py` | 便携工件 bundle、配置、哈希绑定 VFS 文件、独立构建机器 |
| `probes.py` | 有界 PC 探针、输入 buffer、显式 VM 边界提供者 |
| `runtime_hooks.py` | adapter 声明式冷启动边界：handler 字节签名、vreg 改写、分支归一、VFS 视图切换 |
| `runtime_patches.py` | 校验 SDK 和 adapter 声明的库 SHA256 与精确字节，执行内存补丁并记录替代 |
| `reversing.py` | 通用 ELF/AArch64 逆向：字符串、原生反汇编、xref、wildcard 扫描、构建差分、报告摘要 |
| `runtime/__init__.py` | Android 资源清单、文件校验、ELF 身份检查和库路径查询 |
| `runtime/platform.py` | 按 SONAME 解析依赖，保存并重放平台配置，合并运行环境和挂载 SDK 文件 |
| `runtime/collect_art.py`、`runtime/art.py`、`runtime/application.py` | 采集并导入 Android 13 ARM64 平台，在真实 ART 中创建应用上下文、启动 Application 和 Provider，并进入 Framework 主 Looper |
| `runtime/activity.py`、`runtime/services.py` | 单 Activity 诊断及状态恢复、客体 Binder 系统服务 |
| `runtime/processes.py`、`runtime/transactions.py` | 通过 `IApplicationThread` 投递原版 `ClientTransaction`，调度同一 APK 的 Activity 和远程 Service |
| `runtime/window_session.py`、`runtime/display_events.py` | 窗口会话、Binder 输入通道、原版 `DisplayEventReceiver` 所需的虚拟 VSYNC |
| `native/kernel_core/src/` | [Rust 虚拟内核](native-kernel-core.md) 处理 ARM64 系统调用、线程调度、地址空间、文件描述符、虚拟文件系统和 Binder 驱动状态 |
| `kernel/host.py`、`kernel/tasks.py` | 加载宿主扩展，维护 Python 侧线程记录，衔接跨进程等待、设备回调和进程清理 |
| `kernel/binder.py` | Binder 事务与 Parcel 转换、跨进程对象和 FD 传输、服务回调 |
| `resources/android/sdk33/` | API 33 的 `lib64/`、`system/build.prop`、`system/etc/fonts.xml`、`system/fonts/`、`platform.json` 与 `manifest.json` |
| `verify.py` | 通用离线自检与外部回归插件加载 |

## 运行路径

1. **冷启动诊断**　普通 SO 工作区装载 ELF 并执行重定位、构造函数和可选的 `JNI_OnLoad`。执行报告包含缺失的依赖。
2. **离线 ART**　使用采集的 API 33 平台创建 VM，初始化 Framework，通过客体 JNI 表启动应用生命周期并执行 APK 静态入口。
3. **快照函数探针**：相同哈希/基址的 ELF → 明确映射的快照 → 从已知 native 入口调用。
   不是任意线程寄存器/Android 进程的透明恢复。
4. **expanded VM 探针**：目标 ELF → 该构建 handler 表与约定 → runtime dump → 原始
   handler 执行。未知 helper、间接边界、opcode 均停止。
5. **JNI 边界调用**：构造函数/JNI_OnLoad → 按声明式计划调用已注册 native。参数按签名
   编码为 Java 字符串/命名对象/包装类型/Object 数组等；返回对象与 pending exception
   按类/字段汇总。`Jni.call_native` 是同一能力的 Python API，CLI 为 `jni-call`。

compact VM 模块可发现、解析和关联，但**尚未实现通用 compact → expanded 构建器**。
需要 runtime expanded 工件，或通过真实初始化路径让目标库构造运行态模块。

## 报告的含义

- `ok=true` / `returned=true` 仅表示调用到达研究 harness 的返回哨兵，未超出预算。
- `environment_complete=false` 不因返回成功而改变；有 pending exception 也不等于 native
  执行失败，二者分开记录在 `calls[].jni`。
- `events` 记录 import、constructor、PC probe、Java 调用、延迟线程及明确替代。
- `substitutions` 记录环境/VM callback 替代；`loader.bindings` 列出每个导入提供者，
  包括使用 Python ABI 模型而非实际配套库的内存/字符串函数。
- `recent` 和 `instructions` 只在 `--trace` 时采集（逐指令钩子开销高）；报告用
  `trace_enabled` 明确区分。非 trace 模式用 BRK stub 与按地址探针。
- `deferred_threads` 列出单线程模型登记的工作线程，`executed` 指示是否已运行结束。
- 同一机器连续调用会保留所有历史替代，CLI 默认通过 `substitutions_end` 引用顶层历史的前缀。

未知导入绑定到 **执行时 trap**，允许研究不经过该导入的纯函数；并不代表依赖完整。
未知数据符号不能绑定到代码 trap，直接拒绝重定位。未定义 weak symbol 按 ELF 规则取零，
与“未知强符号返回零”明确区分。

## Android 平台和工作区

新工作区默认选择 `api33`。创建时从目标和所有显式依赖出发，递归收集 `DT_NEEDED`。
已有 SONAME 优先。SDK 只读取和校验选中的库，按清单顺序追加，保留显式输入的顺序及基址。
依赖图中的环和重复引用只会引入一份 SDK 镜像。未知库保留在 `loader.missing_dependencies`。
构造函数顺序由 `Loader.initialize` 根据依赖关系决定。

`workspace.json` 记录 `runtime.auto_dependencies` 和 `runtime.json` 的文件身份。
后者包含平台参数、选中库的哈希、适用的导入覆盖和补丁。
显式输入的 SONAME 和哈希均匹配 SDK 时也能使用相同的平台服务。
构建时重验工作区内的副本。预载的库可独立重放。首次动态加载未复制的 SDK 库时，
仍需要相同版本的 SDK 文件。`--runtime none` 和旧版无 `runtime` 的清单关闭 SDK 补库。

运行时以 SDK 的属性、auxv 和时钟为基础，逐键合并工作区环境或 `--environment` 中的值。
虚拟目录和导入覆盖列表合并去重。API 33 默认启用单线程模型，显式关闭时不自动覆盖
`pthread_create`、`pthread_join` 和 `pthread_detach`。平台根据[客体运行状态](android-platform.md)生成 `/dev` 与 `/proc` 内容，将选中的 SDK 原始 ELF 映射到
`/system/lib64/`，用生效的版本和 ABI 属性生成 `/system/build.prop`，并挂载按 `system_fonts` 哈希绑定到工作区的系统字体配置与字体文件。显式 VFS 文件优先。
三个 bionic 调试属性默认为空字符串，其他未声明的属性仍按 `missing_property` 策略处理。

## 环境模型

环境 JSON 的 `"mode": "strict"`（默认）与 `"mode": "compat"` 控制显式运行边界策略：严格模式下
未知 syscall、未解析导入、缺失 Java 方法/条件直接停止；兼容模式分别返回 `-38`、0 或类型默认值，
并记录 `compat-unmodeled-syscall` / `compat-unmodeled-import` / `compat-java-default` /
`compat-java-condition-default` 替代事件。ABI、内存错误与未建模 JNIEnv slot 不受兼容模式放宽。

时间、clock、PID/UID、属性、auxv、伪随机、`getrlimit/setrlimit` 的显式 `rlimits` 表、
文件和 Java 回调均来自 manifest 或显式 provider。`random/rand/lrand48/arc4random_buf`
只有在环境显式覆盖或缺少真实库提供者时才落到 Python 确定性模型；示例环境未覆盖它们时
绑定到真实 `libc.so`。`getrandom` 等 syscall 仍由环境 PRNG 提供可重放实验熵，
**不是 bionic CSPRNG 或真实设备同分布实现**。

`malloc/calloc/realloc` 在加载内置 `libc.so` 时绑定真实 Scudo。为补偿 Unicorn 的
AArch64 TBI 数据访问限制，平台通过 `runtime_library_patches` 对库 SHA256 和 24 条
精确字节校验后，把内部 chunk header tag 的 ORR 指令在内存中替换为 `ADD #0`，并记录
`runtime-code-patch`。匿名映射、VFS 文件和 ashmem 可用 `mremap` 扩缩和迁移，`MAP_FIXED` 可在预留区内替换页面。
`madvise` 支持匿名页丢弃和惰性释放，`msync` 支持共享文件区间写回。
具体限制见[内存映射与框架回归](api33-memory.md)。`free` 是显式 guard：`alloc_boundary`/
harness 分配记审计事件并忽略，位于 mmap 预留区的真实分配指针尾调用解析到的真实 `free`；
越过该边界或未知/已释放模型堆指针仍立即停止。

环境 JSON 可用可选 `mmap` 对象显式声明匿名 mmap 起始地址 `base` 与上限 `limit`
（须页对齐且 `0 < base < limit`），用于重放显式地址布局；缺省保持 harness 默认范围。
默认只保留前 `max_events` 条事件，超出的按类型计入 `events_overflow`，不再保存事件和
替代记录的细节。报告顶层统计整个会话，调用报告只统计本次调用。
显式设置 `Machine.call(event_budget=N)` 时，硬上限取调用前已保留事件数加 `N` 与全局上限中的较小值，
结束后恢复原上限，用于确定性停止后台执行而不依赖宿主机 wall-clock。
zlib 使用宿主 Python zlib，报告为替代；兼容解压不保证不同 zlib 版本压缩产物相同。
`dlsym` 找不到符号时返回 NULL 并设置可读取的 `dlerror` 文本，同时记录
`dlsym-missing`；这不是“未知导入返回零”——直接 ELF 强导入仍绑定执行时 trap。

文件操作只见 manifest 中的 VFS，绝不打开宿主同名路径。目录支持的 syscall 包括
`openat(O_DIRECTORY)`、`getdents64`、`fstat`、目录 `lseek(fd,0,SEEK_SET)` 回卷、
`mkdirat`、`renameat`、`unlinkat`、`fchmodat`、`newfstatat`、`faccessat`；目录内容由
声明目录与文件集合派生，没有 inode/链接计数/时间戳更新语义。工作区可通过
`--vfs-file VFS_PATH=HOST_PATH` 把大文件（例如真实的 `base.apk`）按 SHA256 复制并绑定到
VFS；`Android.add_file` 允许超过 16 MiB 的文件内容，读取按块进行且 `lseek` 上界跟随
文件长度，写入仍受 16 MiB VFS 写入预算限制。真实 APK 的 ZIP EOCD/中央目录解析依赖
这个大于 16 MiB 的 `lseek` 能力。

`prctl` 仅建模显式选项：`PR_SET_NAME`/`PR_GET_NAME`、`PR_GET_DUMPABLE`、
`PR_SET_DUMPABLE`、`PR_SET_NO_NEW_PRIVS`、`PR_GET_NO_NEW_PRIVS` 和 Android 匿名 VMA
命名 `PR_SET_VMA(0x53564d41)`（记录 `prctl-vma-name`）；其他选项停止。
异步信号支持 `kill`/`tkill`/`tgkill`、`rt_sigaction`、`rt_sigprocmask`、`rt_sigpending`、
`rt_sigtimedwait`、`sigaltstack` 以及 ARM64 内核 ABI 的 `rt_sigframe`/`ucontext`/`siginfo`
和 `rt_sigreturn`。投递时保存通用寄存器、PSTATE、信号掩码、备用栈和 FPSIMD 上下文，并支持
`SA_SIGINFO`、`SA_ONSTACK`、`SA_NODEFER`、`SA_RESETHAND`；阻塞中的 sleep/futex/select/poll/
epoll/套接字等待会被可投递信号中断为 `-EINTR`。信号在系统调用或调度边界协作投递，不模拟
同步 CPU 故障信号；`SA_RESTART` 重启语义、`rt_sigsuspend`、`rt_sigqueueinfo` 的发送者凭据和
实时信号 `sigval` 仍停止或未建模。
通用内核补充实现了 `memfd_create`（含 `F_ADD_SEALS`/`F_GET_SEALS` 基本密封检查与 mmap 文件
回写）、`statx`、`pwrite64`、`pselect6`、`close_range` 和 `clock_getres`。
网络访问、DNS、反向解析和未建模信号默认失败。对已允许的套接字，`offline_network: true` 让带目标
地址的 `sendto` 返回 `-ENETUNREACH` 并记录替代。平台支持到内存日志服务的本地数据报。
显式设置 `host_network: true` 后，允许的 IPv4/IPv6 套接字使用宿主非阻塞 TCP/UDP，阻塞调用
由 native 调度器按宿主就绪事件挂起，`poll`/`ppoll` 以及包含宿主套接字的 `epoll` 等待由同一
路径唤醒；Bionic DNS 通过虚拟 `/dev/socket/dnsproxyd` 文本协议代理到宿主解析器。该模式使用
宿主真实网络和等待时间，不承诺离线确定性；活动主机套接字拒绝快照/检查点。
`clone` 仍未实现。单线程模式下，`pthread_create` 把任务加入 FIFO 就绪队列。
`Android.run_deferred_threads(limit=1)` 执行一次调度，省略上限时处理本轮开始时已就绪的任务。
`sched_yield` 可执行另一项就绪任务，嵌套让出最多进入两层工作线程。
每个工作线程拥有独立栈、TP、errno 和 JNIEnv。模型 pthread 键在退出时最多执行四轮析构。
`pthread_join` 或 `pthread_detach` 负责执行尚未运行的任务并回收其栈和线程区。
重复使用已回收的句柄返回 `ESRCH`，等待正在执行的上层线程或自身返回 `EDEADLK`。
这套调度串行执行，无法复现抢占和锁竞争。
`alloc_boundary` 用于显式运行时边界对象；在无真实 `free`
提供者或模型堆场景下，guest `free` 会记录 `boundary-free-ignored` 而不释放；普通未知/
重复 free 仍立即停止。真实 `libc` 分配器模式下，边界对象仍由上述 guard 审计忽略，
真实 mmap 分配指针交给真实 `free`。

Java 方法需按 class/name/descriptor/static 注册；JNI 对象生命周期是研究会话持有，
未模拟 ART 引用计数和垃圾回收。非虚调用检查声明类。未注册方法和未知 slot 会停止。
`GetPrimitiveArrayCritical`/`GetStringCritical` 以带 `isCopy=1` 的副本建模。
`--java-model` 的命名对象/方法动作是显式边界，独立计划调用之间清空 pending exception
会写入 `jni-plan` 事件。

adapter 可声明 `runtime_hooks`（带 handler RVA、原始字节证据、模块 header magic/total、
vreg 匹配/替换、来源说明）。hook 在计划调用显式给出 `activate_runtime_hooks` 前不安装，
激活后记录 `runtime-hooks-activate`，实际改写记入 `substitutions`。模块定位以当前 VPC
减去声明 offset 候选并校验候选地址的 header magic/total，避免同一内存存在多份残留/
已释放模块副本时选错基址。provider 可声明 VM helper 边界（handler RVA、原始字节、
模块 header magic/total、参数/结果 vreg）；具体应答只来自环境 JSON 的
`vm_helper_responses`，命中时写入结果 vreg 并记录 `vm-helper-response` 替代，
未声明 provider 或重复/非法应答直接拒绝。环境可选 `entropy` 块按 `op`（`random`/`rand`/
`lrand48`/`srandom`/`srand`/`srand48`/`arc4random_buf`/`getrandom`）、可选调用点 `lr`、
可选 `skip` 及有序 `values` 提供外部确定性熵流；命中时记录 `entropy-stream`，跳过
前缀记 `entropy-stream-skip`，规则耗尽或缓冲长度不匹配立即停止。

真实 `libdl.so` 的代码可执行，但它依赖的 `__loader_*` 在 `ld-android.so` 中是占位
`bti c; brk #0x100`，因此这些符号通过 `runtime_import_overrides` 显式绑定到运行时
模型。内置 SDK 自动提供这些绑定。`__loader_shared_globals` 提供合成的 auxv/StaticTlsLayout 共享区。
`dlopen` 支持已加载镜像、模型库和工作区登记的 APK 与 SDK 来源，不会扫描宿主目录。
`__loader_cfi_fail` 及未实现的 namespace 管理函数若被调用立即停止。`dladdr` 根据已装载镜像范围和符号表填写
`Dl_info` 并记录 `dladdr` 替代；这不是完整 Android linker 语义。
环境可用 `model_libraries` 将 soname 映射到已建模符号列表，形成无真实 ELF 的模型库句柄；
`dlsym` 对模型库句柄只返回该库声明的符号，未声明符号仍是 `dlsym-missing`。内建的
`libandroid.so` [按需加载](android-platform.md#libandroidso-与框架依赖)，提供 [Looper、传感器和帧回调](android-platform.md#事件与离线服务)，绑定 APK 后提供 `AAsset*`。环境的 `data_symbol_models`
可按符号名声明缺失强数据符号的大小和适用镜像。重定位时仅对未解析的对象符号分配
零填充存储并记录 `data-symbol-model`。每项最多 1 MiB，总计最多 16 MiB。

当前页权限按 `PT_LOAD` 页合并，支持 VERSYM/VERDEF/VERNEED 名称匹配与隐藏版本筛选、
`PT_TLS` 模板、`DTPMOD64`、`DTPREL64`、`TPREL64`、`TLSDESC`、bionic AArch64 GNU IFUNC resolver ABI、
延迟 `GLOB_DAT/JUMP_SLOT` 解析，以及与 bionic 布局一致的 TLS/TCB/DTV harness 槽位。
按 [Android 13 bionic](https://android.googlesource.com/platform/bionic/+/android-13.0.0_r1/libc/private/bionic_elf_tls.h) 的 DTV 布局为每个线程维护模块地址。
静态 TLS 从重定位后的初值区复制，动态 TLS 由描述符、`__tls_get_addr` 或 `dlsym` 按需分配。
动态单模块最多 8 MiB，对齐最多 4 KiB，并受模型堆预算约束。初始执行模型需要剩余静态空间。
不实现完整 linker namespace、COPY relocation、动态 unload 或完整
Android linker 语义；导入解析顺序为 manifest 加载顺序，不得据此宣称与 Android 完全一致。

## 明确未验证

没有新版实物对照、完整 VM 浮点等价、全链真实捕获差分、完整 Android 冷启动、
真实 ART/DEX 行为或任意旧云快照直接运行。合成环境与声明式 Java 边界下可以跑通
构造函数、`JNI_OnLoad` 和公开命令，但这仍是 native 返回，不能证明真机初始化、
签名内容或协议正确；延迟 worker 不执行。当前只有一个构建经过实测，跨版本能力仅为
架构层面的可替换工件/适配/模型设计，未经第二套新版工件验证。没有新增生产请求，
也不包含真实设备访问。
