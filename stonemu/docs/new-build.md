# 新版工件接入

目标是把变化限制到**新工件 + 新适配/环境/证据**，不是每次复制一份模拟器。
但入口、VM 约定或容器格式变化仍须确认，不能继承旧值碰运气。

## 1. 建立身份与通用装载证据

准备新 ELF、同一安装或进程的应用依赖、字节码 VM dump 和来源记录。
执行 `inspect` 检查 ELF 类型、LOAD、导入和动态表，再用 `init` 建立新工作区。
默认的 `api33` 会递归补齐 `DT_NEEDED` 中的已知系统库。`--apk` 和可重复的 `--split-apk`
可提供应用依赖和资源。`dlopen` 会按需加载其中的库以及 SDK 库。用 `--dependency` 提供其他
库或覆盖已有构建。需要完全复现一套外部依赖时使用 `--runtime none`。
核心可以支持新布局/基址，但未知 relocation 必须先实现 ABI 语义和测试，不能 `continue`。

运行 `boot`，先核对 `runtime.auto_dependencies` 和 `loader.missing_dependencies`。
按需提供实测 auxv、属性、时钟和必要 VFS 内容。为观察路径而使用合成常量时，保留来源和替代记录。
`examples/environment.synthetic.json` 只能作为实验模板，不能称为真机数据。

真实配套库同样按哈希绑定：工作区记录每个依赖的 SHA256、长度和来源名；不要用文件名
或目录结构猜测版本。`ld-android.so` 的 `__loader_*` 符号是 `bti c; brk #0x100` 占位，
不能当作实现执行。SDK 为匹配的库自动配置 `runtime_import_overrides`，将占位符绑定到链接器服务
（见 [平台和工作区](architecture.md#android-平台和工作区)）。所有依赖偏移和补丁都必须按当前构建的实际字节核验，
不能把旧库偏移套到新版本。

`malloc/calloc/realloc` 默认交给真实 `libc.so` 的 Scudo；`free` 由显式 guard 在边界对象
审计与真实 `libc free` 尾调用之间分流。Unicorn 的 ARM64 数据访问没有 AArch64 TBI
通路，真实 Scudo 会在内部 chunk 指针上使用 top-byte tag 1/2。SDK 的
`runtime_library_patches` 按目标库 SHA256、SONAME 与精确原始字节校验后把对应
ORR 指令替换为 `ADD #0`，并把全部补丁列入 `runtime-code-patch` 替代记录。
使用内置库时，应用适配器可以省略这组补丁。旧适配器中的同一位置和字节只应用一次，冲突会报错。
更换 `libc.so` 或构建时必须从新库重新提取并核对这组补丁，字节不符会直接停止，
不能把旧偏移或旧字节模式套到新版本。该机制只补偿 Unicorn 缺少的 TBI 地址标签忽略，
其余分配器与真实 `libc` 代码照常执行；`mmap` 预留区内的 `MAP_FIXED` 提交及
`madvise(MADV_DONTNEED/MADV_FREE)` 是显式 syscall 模型。

## 1.5 声明式 Java 边界与 native 调用计划

不要在核心里添加应用类名。每个构建或工作区提供自己的 `--java-model` JSON，
声明命名对象、`class_loader` 行为和方法的确定性动作；`init` 复制文件并绑定 SHA256，
`Workspace` 每次加载重验。未知方法必须保持停止；新增方法先在实际 JNI 调用事件中
确认 class/name/signature/static，再在模型里按实测边界补充，同时更新模型
`source`，注明哪些值是合成边界而非设备观测。

用 `jni-call --plan ...` 把一次 native 调用链写成声明式 JSON（schema、source、calls、
参数标签见 `docs/jni-boundary.md`）。每个 call 可带可选 `set_wall_time_ns`（0..2^63-1
纳秒）作为显式 wall clock 边界：进入该调用前设置 `clock_gettime(CLOCK_REALTIME)`/
`gettimeofday`/`time` 的读值并记录 `wall-time-boundary` 替代事件；单调时钟与默认行为
不变，用于复现同一次捕获请求中进程启动秒与请求秒不同的时间线。计划中的命令号、字符串和
命名对象都是研究输入，不是自动采集状态；输出报告包含 `java_model.sha256`、
`jni_plan.sha256`、`registered_natives`、每次调用的 `jni.return_value`/
`pending_exception` 和 `deferred_threads`。合成模型下命令返回异常对象或 null 只说明该边界
下的 native 执行结果，不能当作真机初始化成功或签名正确。

真机参考配置可以复用这些通用机制：用 `when` 把按参数查询返回不同结果的 Java 方法
逐项绑定到捕获到的设备参数；环境 JSON 提供 `pid`/`uid`/`wall_time_ns`/`properties`
（以及可选 `missing_property: "empty"`，让未提供属性按 Android 语义返回空串并记录
`property-missing`）、`inodes`（规范化绝对路径到正整数 inode 的显式映射，供
`stat`/`fstat` 复现真实目录/文件身份）、`rlimits`（如 `{"7":[32768,32768]}` 对应
`getrlimit/setrlimit` syscall 163/164）和工作区 VFS 文件的可选 `mtime`
（`create(..., vfs_files=[(path, host, mtime)])`，用于复现指定文件的修改时间字段）。
`runtime_import_overrides` 同时作用于镜像内部重定位与显式 `dlopen` 句柄后的 `dlsym`
查找，使被覆盖的系统函数不会从真实依赖库重新解析回原实现。这些是让输入和设备状态可
声明化的工具，**不自动保证与某台真机签名逐字节相同**：完整签名还取决于同进程调用计数、
API 首次调用时间、持久状态、ASLR/栈地址、PRNG 状态、Java/ART 边界和中间层模块路径；
缺少这些证据时只报告逐字段一致/不一致，不能把合成边界输出称为真机签名。

## 1.6 显式 runtime hooks 与通用逆向工具

跨版本冷启动中若目标 ELF 需要特定环境副作用（如用资源初始化子模块），不要改写核心逻辑：
把该构建的 handler RVA、原始字节签名、模块 header magic/total、vreg 匹配/替换值、
上下文环境键和触发条件写入 adapter 的 `runtime_hooks`，并在计划调用上用
`activate_runtime_hooks` 显式激活。每次改写、状态归一、APK 视图切换/恢复和边界 free 都要
进入 `substitutions`/`events`；adapter 校验不通过的字节签名或非预期返回值直接停止。
`apk-entry-view` 的 `restore_offsets` 必须与 `offsets` 不相交；进入恢复偏移后会把
原始完整 APK 放回 VFS 并记录 `runtime-vfs-view-restore`。这类恢复用于避免初始化前
提前进入扫描路径时把单条目视图误当作完整 APK 输入。

`examples/environment.synthetic.json` 的 `package_code_path` 只是合成环境键。

新版本算法排查先用通用工具建立证据：`strings` 找可疑标签，`native-disasm` 核对
指令/字节，`xrefs` 找代码/ADRP 引用，`scan-pattern` 建可重复的 wildcard 签名，
`diff` 对比两版 ELF 的导入/导出和布局，`trace-summary` 汇总运行报告的调用、
导入提供者、替代项、Java 调用和探针命中。这些工具不替换上面的真机/真实捕获验收。
若新版本/新 libc 继续使用真实 Scudo，还必须为新的 `libc.so` 重新生成并校验
`runtime_library_patches`；runtime hook 的模块定位按当前 VPC 候选地址校验 header，
不依赖“内存中第一份模块头”或旧堆地址。

## 2. 定位 VM dispatch 与真实 handler

`scan-dispatch` 在非执行 LOAD 和相对重定位里找连续代码指针，只有候选意义。
从 VM 执行循环中的 `ldrh opcode`、`ldr handler,[table,opcode,lsl #3]`、`br handler`
确认索引和表来源，再追初始化中对指针的复制/修正。

不能只看到大量可执行指针就称为 opcode 表；某些构建本身就有逐项修正。
`handlers-from-dispatch` 需要明确的表 ELF VA、数量、实测 VPC 寄存器和证据文字。
若有指针编码，用该构建适配 `dispatch.adjustments` 显式给出区间、delta、stride；
同时记录原生解码函数的字节签名。

如果表只在运行时出现，使用同构建快照/目标库初始化后的可观察值建立元数据；不要用
旧表填充。当前 CLI 的静态 scanner 不能代替运行时表定位。

## 3. 独立确认 VM 约定

适配中的 `vm.registers` 分别标识 VPC、虚拟寄存器区、frame、dispatch、context、
module context。通过 handler/调用栈和探针确认参数寄存器、返回寄存器、栈与返回槽。
`native` 中的 DATA/helper/indirect 地址均是带来源和字节签名的 ELF VA。

先选单一整数纯函数、内存拷贝/比较，再做有状态函数、跨模块 helper 和复杂链。
不得把旧 FP 簿记 bypass 复制到新版；其地址和作用需要重新确认。
不同执行约定超出当前描述符支持范围时，再给核心增加小范围策略及合成测试，而非
散落硬编码或增加“兜底返回零”。

## 4. 确认模块与运行布局

`extract` 按哈希保存 compact 镜像，输出源 ELF 哈希、压缩编码和文件偏移。
模块名称不能按长度自动推断。已支持 header revision 为 `0x40400`、header word15 为 112；
新 revision 明确拒绝，需要格式研究后增加适配。

runtime dump 的 TLV 可能已清除；要解析导入导出时，在 workspace 的 module 记录里加
`template: {"file": "...", "sha256": "..."}`，提供独立核对过的 compact 模板。
框架检验几何，不会因为长度相同就断言是同模块。进阶脚本可调用
`Module.expanded_candidates(enter_opcode=实测值)` 产出候选，再用导出入口和真实 trace 确认。

VM 执行只接受 expanded 区文件偏移；当前不提供通用 compact 展开器。
DATA base 的字符串拟合仅是候选证据，必须与实际 DATA handler 返回值或多种非字符串
读写路径校验；不要单凭可读字符串就把整个布局标为 verified。

## 5. 对应构建快照与样本验证

快照依赖相同 ELF 哈希和 load bias。旧进程堆地址、导入地址、Java handles 不可搬用到
新构建。指针迁移只能逐项记录 expected/value/reason，并验证新的映射和上下文。

验收至少分开：
1. 工件解析/装载通过。
2. 原始 handler/native 函数输入输出差分通过。
3. 替代环境下链路返回，与替代清单同时保存。
4. 对应真实捕获逐字节或字段/MAC 对拍。

第 3 项不能代替第 4 项；返回 Map、字段数和长度都不能证明签名正确。
新适配先新增精确哈希的回归数据，才记录兼容范围。当前仅已验证一套旧构建的离线整数基线，
以及在合成环境/声明式 Java 边界下使用真实配套库、`JNI_OnLoad` 和公开命令链的结果；
这些替代依赖合成环境键、adapter hooks 和从真实 APK 派生的视图。
**仍没有第二套新版实物对照，也没有真实 ART/DEX、真机签名或服务端验证**。
早期没有绑定 APK 或 VFS `lseek` 仍限制在 16 MiB 时，APK 解析 hook 会返回错误并包装成
内部异常；修复大文件 `lseek` 并绑定 APK 后该失败消失。
跨版本能力目前只是架构设计（外部 adapter/environment/java-model/vfs 配置），不是
已验证的新版兼容；通用 ELF/AArch64 工具用于加速下一版工件证据收集与算法差分。

接入第二版本是否成功，至少需要以下独立证据：新 ELF 哈希与依赖解析/重定位通过；
新的 dispatch/VM 约定适配且 handler 差分通过；构建自己的声明式 Java/VFS 边界并让
公开 init 链返回预期结果；对应真实捕获或签名字段对拍通过。只有这些证据同时具备，
才能宣称对那个版本兼容，不能从当前单版本结果推断。
