# StonEMU 独立研究模拟器

基于目标工件和 Unicorn 的 **AArch64 / 字节码 VM 离线研究框架**。独立于其他
研究脚本和云快照 runner；安装后不导入旧项目，不修改 `sys.path`，不连接设备，
不把目标库的文件/网络调用转发到宿主系统。

这是可更换工件和构建适配文件的研究底座，**不是“换任意新版目标库就自动完成
Android 初始化并生成有效签名”的成品**。当前只对一套真实工件和一套依赖做过实测，
尚未验证真实跨版本兼容。

## 已实现

- 无节表依赖的 ELF64 little-endian AArch64 `ET_DYN` 解析、按 `PT_LOAD` 映射、
  BSS 初始化、多库符号绑定。支持 RELA、Android APS2 RELA、RELR、`PT_TLS` 静态区的
  `R_AARCH64_TLS_TPREL64`、bionic AArch64 GNU IFUNC resolver 及 `GLOB_DAT/JUMP_SLOT`
  延迟解析；未知 relocation 明确拒绝，不悄悄跳过。
- 有指令数/超时/内存/事件上限的原生函数调用、可选单次调用 `event_budget` 事件数上限、
  PC 探针、最近执行位置和 JSON 报告。`--trace` 开启逐指令 Python 钩子与最近 PC 记录；
  默认用 BRK stub 和按地址钩子避免全局逐指令开销。未知导入、未映射内存、非法跳转立即停止；
  代码修改及探针更新刷新 TB。
- 显式 bionic/Android 环境模型：堆、内存/字符串、printf 子集及 AArch64 `va_list`、
  稀疏匿名 mmap 预约/按需提交（含预留区内 `MAP_FIXED` 匿名提交与
  `madvise(MADV_DONTNEED/MADV_FREE)` 页级模型）、bionic TLS/TCB/DTV 布局、栈保护、
  errno、虚拟文件与目录、`prctl`（线程名/Android VMA 命名）、时间、属性、auxv、
  伪随机、zlib 子集、rlimits 和显式单线程同步模型。环境可用可选 `entropy` 规则按
  `random/rand/lrand48/srandom/srand/srand48/arc4random_buf/getrandom`、可选调用点 `lr`
  与前缀 `skip` 提供外部确定性熵流并记录 `entropy-stream` 替代，耗尽或缓冲长度不匹配即停止。
  环境可选 `mmap` 对象可显式固定匿名 mmap 起始地址与上限：
  `{"base": 0, "limit": 4096, "source": "..."}`（值须页对齐且 `0 < base < limit`；
  未提供时保持默认 0x500000000000 / 0x600000000000），用于重放目标进程的地址布局夹具。
- 加载内置 `libc.so` 后，`malloc/calloc/realloc` 默认绑定到该库的
  Scudo 分配器；`free` 作为显式边界 guard，对 `alloc_boundary`/harness 分配记录审计事件后
  忽略，其余 mmap 分配指针尾调用真实 `libc.so` 的 `free`。由于 Unicorn 的 ARM64 数据
  访问缺少 AArch64 TBI（top-byte ignore）通路，SDK 的 `runtime_library_patches`
  按库 SHA256 与精确原始字节校验后，把真实 `libc.so` 中 24 条 Scudo 内部 chunk header
  tag ORR 指令在内存中替换为等价 `ADD xD, xN, #0`，并在 `substitutions` 记录
  `runtime-code-patch`；库本身与其余分配器指令保持真实执行。真实
  `libc/libm/libdl/libz/liblog/libc++` 可由工作区按哈希装载；`ld-android.so` 的
  `__loader_*` 只是未绑定占位（`bti c; brk #0x100`），由显式的动态链接器服务模型
  （`__loader_dlopen/dlsym/dlvsym/dlerror/dlclose/dladdr`）承接，未建模的 namespace
  服务明确停止。
- JNI 1.6 字符串、基础数组、原生方法注册、签名绑定 Java 调用、实例/静态字段读写、
  包装类型、pending exception、符号 `ClassLoader` 与基础 `HashMap`。Java 层通过
  SHA256 绑定的声明式模型（`--java-model`）提供命名对象和方法动作，同一方法可用
  `when` 条件按整数/字符串实参分派不同返回值；核心不含应用类名；未注册 Java 方法、
  未匹配条件、未知 JNI slot 明确停止。`Jni.call_native` 与 CLI `jni-call` 可按声明式
  参数调用已注册 native 并报告对象化返回值/pending exception。
  `pthread_create` 在单线程模型下记录为未执行的延迟 worker，不声称真实并发。
- SHA256 绑定的快照映射、镜像覆盖、明确列出的指针修正，以及旧 manifest 转换。
  不扫描“像指针”的值全局重定位，不自动给缺失区域补零。
- adapter 可在 `runtime_hooks.vm_helper_provider` 声明 VM helper 边界（handler 字节证据、
  helper id、模块 header、参数/结果 vreg），由环境 `vm_helper_responses` 提供整数或字符串
  应答并记录 `vm-helper-response` 替代；未声明的 provider 或重复/非法应答直接拒绝。
- 字节码 VM 容器发现/提取、已知格式的导入导出/hash 关联、符号 XOR 解码、分发表候选扫描、
  hash 绑定 handler 元数据和 **目标 ELF 自己的 ARM64 handler 执行**。
- 一个绑定 ELF 哈希的独立适配文件，包括分发表指针解码和整数探针回归；适配常量与
  回归数据不进入通用核心。

## 稳定接口与严格/兼容模式

核心在 `stonemu/interfaces.py` 暴露可替换的抽象接口：

- `Backend`：CPU、内存、寄存器、执行与 hook；当前默认实现是 `stonemu.core.backend.UnicornBackend`，
  `Machine` 通过 `machine.backend` 调用，`machine.uc` 仅作为兼容旧调用点的原始 Unicorn 访问属性保留。
- `VFSProvider`：虚拟文件系统契约；当前由 `stonemu.android.vfs.MemoryVFS` 实现，`Android.vfs` 为实例。
- `JavaBridge`：声明式 Java/JNI 边界；`stonemu.android.jni.Jni` 实现该接口。
- `SyscallHandler`：syscall 分派契约；`Android.handle(machine, explicit)` 实现并由 `machine.syscall` 调用。
- `Profile`：哈希绑定 profile 契约；`stonemu.profile.AdapterProfile` 实现 `load_profile` / `load_adapter`。
- `Debugger`：探针注册与分派契约；`stonemu.debugger.ProbeDebugger` 实现 `Machine.add_probe/remove_probe`。

环境 JSON 可选 `"mode": "strict"`（默认）或 `"mode": "compat"`。严格模式下未知 syscall、未解析导入、
未注册 Java 方法或未匹配 Java 条件直接停止；兼容模式只对这些显式运行边界提供可审计回退：
未知 syscall 返回 `-ENOSYS`（`-38`），未解析导入返回 0，缺失 Java 方法/条件返回类型默认值，
并分别在 `substitutions` 中记录 `compat-unmodeled-syscall`、`compat-unmodeled-import`、
`compat-java-default`、`compat-java-condition-default`。结构/ABI 错误、非法内存访问和未建模
JNIEnv slot 在两种模式下仍然停止，不会静默成功。

## 默认 Android 环境

新工作区默认使用 **Android 13 / API 33 / arm64-v8a**。StonEMU 提供平台库、动态链接器服务、
bionic 运行环境、合成系统属性和虚拟文件系统。只需提供目标 ELF，应用私有库可用
`--dependency` 追加。

```powershell
py -3.10 -m stonemu init workspace/demo --so target.so
py -3.10 -m stonemu boot workspace/demo
```

资源按 API 版本组织，目录参考了 [unidbg 的 Android 资源目录](https://github.com/zhkl0228/unidbg/tree/master/unidbg-android/src/main/resources/android)。
沿用本仓库已有的 7 个 ELF，文件名保留原始 SONAME。

```text
stonemu/resources/android/sdk33/
├── manifest.json
├── platform.json
├── NOTICE.md
├── apex/com.android.tzdata/etc/tz/tzdata
├── lib64/
│   ├── libc.so       libm.so     libdl.so    ld-android.so
│   └── libc++.so     liblog.so   libz.so
└── system/
    └── build.prop
```

`init` 递归读取目标和显式依赖的 `DT_NEEDED`，先按 SONAME 匹配已有镜像，再查找已指定的 APK，最后由 SDK 补齐缺失的
系统库。例如只依赖 `libc.so` 时，会加入 `libc.so`、`libdl.so` 和 `ld-android.so`。
没有声明依赖的 ELF 不会附带 7 个库。工作区将选中的 ELF 和平台配置分别保存到
`artifacts/` 和 `runtime.json`，记录大小和 SHA256。查看 `runtime.auto_dependencies`
可确认自动加入的 SDK 库，查看运行报告的 `loader.missing_dependencies` 可定位缺失项。

- `--runtime none` 关闭平台自动配置和补库。旧工作区沿用原有清单，改用 API 33 需新建工作区。
- 对未预载的库，`dlopen` 可从已绑定 APK 或安装包的 SDK 清单按需装载。SDK 文件须与
  创建工作区时记录的哈希一致。动态装载的路径、地址与哈希记入 `dynamic-library`。
  `dlclose` 释放句柄引用，已映射模块继续驻留。未声明的库返回 NULL，可通过 `dlerror` 查询。
- `--environment` 替换工作区环境设置，在 SDK 默认值上逐项覆盖属性、时钟和 auxv。
  默认采用单线程模型。模拟器根据当前客体状态生成 `/proc`，提供虚拟设备与属性区。
  时区默认为 UTC，设置 `properties` 中的 `persist.sys.timezone` 可选择 `Asia/Shanghai` 等时区。
  显式 VFS 文件优先于平台生成的
  `/system/build.prop` 和 `/system/lib64/*.so`。应用 APK、Java 模型和设备数据需另行提供。

Python 的 `create()` 与 CLI 使用相同的默认值。可用 `doctor` 或 `verify_bundle()` 校验整个 SDK。

```python
from stonemu.runtime import verify_bundle
from stonemu.workspace import create

verify_bundle()
doc = create("workspace/python-demo", "target.so", runtime="api33")
print(doc["runtime"]["auto_dependencies"])
```

### 从 APK 创建工作区

```powershell
py -3.10 -m stonemu init workspace/apk-demo --apk base.apk --library libexample.so `
  --split-apk config.arm64_v8a.apk --package-name com.example.app
py -3.10 -m stonemu boot workspace/apk-demo --logcat
```

`--split-apk` 可省略或重复指定。`--library` 按文件名查找包内的 `lib/arm64-v8a/`。
也可用 `--so target.so --apk base.apk` 为外部 ELF 提供应用资源。
`--package-name` 设置虚拟安装路径和默认进程名，省略时为 `stonemu`。
Python 对应调用为 `create("workspace/app", apk="base.apk", library="libexample.so", splits=["config.arm64_v8a.apk"])`。

NDK 资源访问支持 `AAssetManager_fromJava`、`AAssetManager_open`、读取、定位、长度、
缓冲区和关闭。Java 层的 `android/content/res/AssetManager` 对象由调用者的 JNI 模型提供。
默认报告只记录日志元数据。`--logcat` 会把最近 256 条客体日志写入报告，可能含有应用数据。
实现细节及支持范围见 [Android 平台说明](stonemu/docs/android-platform.md)。

## 安装与检查

运行环境：Python **3.10+**；本机运行验证使用 Python 3.10.5、Unicorn 2.1.4、
Capstone 5.0.9。构建后端固定为本机已确认的 setuptools 82.0.1。

在仓库根目录：

```powershell
py -3.10 -m pip install .
py -3.10 -B -X utf8 -m stonemu doctor
py -3.10 -B -X utf8 -m unittest discover -s stonemu/tests -t . -v
py -3.10 -B -X utf8 -m stonemu.verify --report 'verify-001.json'
```

安装后也可以在任意目录使用 `stonemu doctor` / `python -m stonemu doctor`。
不安装时可直接从仓库根目录运行，依赖见 `requirements.txt`。

构建 wheel：

```powershell
py -3.14 -B -X utf8 -m pip wheel . --no-deps --no-build-isolation --wheel-dir dist
```

上述无隔离构建命令要求该解释器已有 setuptools 82.0.1；没有时用普通
`python -m pip wheel . --no-deps --wheel-dir dist` 建立隔离构建环境。
运行 Unicorn 使用具备运行依赖的解释器，不代表 Python 3.14 已有这些依赖。
`stonemu.verify` 默认运行通用单测和源码解析；`--workspace` 必须与 `--regression <plugin.py>`
一起提供，外部插件需定义 `verify(workspace)` 并返回 JSON 可序列化结果。

## 1. 建立工件工作区

工作区必须是**新目录**。ELF、依赖和 dump 复制为按 SHA256 命名的文件；后续加载
重新校验哈希和长度，修改二进制必须重新建立工件身份。大文件（例如真实的 `base.apk`）
可通过可重复的 `--vfs-file VFS_PATH=HOST_PATH` 绑定到工作区 VFS：文件复制为
`artifacts/<sha>.bin`，在 manifest 的 `vfs_files` 中记录路径、长度、模式和 SHA256，
每次 `Workspace` 加载/构建都重验身份。VFS 按内容大小支持超过 16 MiB 的只读文件读取和
`lseek`；写入仍受文件/内存预算约束。VFS 的 `stat`/`fstat` 默认保持合成 inode=0；若边界实验
需要真实 inode，可在环境 JSON 中显式声明 `inodes`（规范化绝对路径到正整数的映射），
`add_file(..., inode=...)` 也可直接绑定文件 inode 并在重命名后保留。`__system_property_get`
默认在缺属性时停止；显式设置 `missing_property: "empty"` 后按 Android 语义返回 0 并写入
空串，同时记录 `property-missing` 替代事件。`runtime_import_overrides` 除了覆盖镜像内部重定位，
也会在显式 `dlopen` 句柄的 `dlsym` 查找中生效，避免真实镜像把已声明覆盖的系统函数重新解析回
原实现。环境还可通过 `model_libraries` 声明“仅由运行时模型提供的库 soname → 符号列表”映射：
这类库没有真实 ELF，`dlopen` 在镜像之外返回专用句柄，`dlsym` 只解析该库声明的符号，未声明符号
与缺失库仍分别记录 `dlsym-missing` / `dlopen-missing` 并返回 NULL。当前内建了最小
`libandroid.so` 的 `ALooper_*` / `ASensor*` 显式 ABI 模型（无真实事件源与传感器清单），
各次调用都会记录替代事件。

```powershell
py -3.10 -m stonemu inspect 'D:\private\target.so' --modules
py -3.10 -m stonemu init 'workspace/build-a' --so 'D:\private\target.so' `
  --dependency 'D:\private\libapp.so' --module 'module.bin' `
  --adapter 'profile.json' `
  --vfs-file '/data/app/example/base.apk=D:\private\base.apk'
```

配套库可以通过重复 `--dependency` 提供。库加载顺序和 load bias 记录于
`workspace.json`；不会根据旧文件名猜测版本或依赖目录。

工作区可通过 `--workspace` 指向已建立的工作区，也可以使用
`stonemu/examples/environment.synthetic.json` 作为合成环境模板；它不是采集到的真实设备环境。

## 2. 原生函数 / 冷启动诊断

```powershell
py -3.10 -m stonemu native 'workspace/build-a' --symbol exported_function --args '[41]'
py -3.10 -m stonemu native 'workspace/build-a' --plan 'probe.json' --report 'run-001.json'
py -3.10 -m stonemu boot 'workspace/build-a' --jni `
  --environment stonemu/examples/environment.synthetic.json --report 'boot-001.json'
```

`boot` 执行构造函数，`--jni` 额外调用 `JNI_OnLoad`。不保证完成 App/插件初始化。
合成环境仅用于确定性实验，**不是采集的真实设备环境**。真实配套库可由工作区按哈希装载，
依赖完整时构造函数和 `JNI_OnLoad` 可以返回；缺失依赖、未建模 Java 方法或未支持的环境边界
仍会明确停止。

### Java 边界模型与 `jni-call`

Java 层是显式声明式符号边界，不是 ART/DEX 执行器。`--java-model` 指定的 JSON 在
`init` 时复制进新工作区并按 SHA256 校验；核心不内嵌应用类名。模型对象可声明
`class`、`model: class_loader` 和字段（整数/布尔、字符串、引用其他命名对象）；方法按
`class/name/signature/static` 绑定动作：`return_object`、`constant`、`string`、
`field`、`store_fields`。未提供的方法不会返回猜测值，而是停止执行。模型顶层可选
`stack_trace` 对象用于配置 `Thread.getStackTrace` 的合成单帧，未提供时使用通用默认值。

已注册的 JNI native 可通过 Python API `Jni.call_native(...)` 或 CLI `jni-call` 调用。
`jni-call` 先执行构造函数和 `JNI_OnLoad`，再按计划逐项调用：

```powershell
py -3.10 -m stonemu jni-call 'workspace/build-a' --plan 'jni-plan.json' `
  --environment stonemu/examples/environment.synthetic.json `
  --instructions 100000000 --timeout 120 --report 'jni-report.json'
```

```json
{
  "schema": 1,
  "source": "declared research inputs, not observed device state",
  "calls": [
    {
      "class": "test/Native", "method": "inc", "signature": "(I)I", "args": [41],
      "activate_runtime_hooks": ["example-hook"],
      "set_wall_time_ns": 1700000000123456789
    }
  ]
}
```

`set_wall_time_ns` 是可选的外部时钟边界：在该调用进入前把显式 wall clock（`clock_gettime(CLOCK_REALTIME)`、
`gettimeofday`、`time`）设为给定的 0..2^63-1 纳秒值，并记录 `wall-time-boundary` 替代事件；
单调时钟和默认行为不变。`activate_runtime_hooks` 是可选的声明式激活列表；它只激活工作区 adapter 的
`runtime_hooks`，未激活的 hook 不会安装探针。adapter 中的 `runtime_hooks` 还必须
提供关键 handler 的 RVA、原始字节签名、模块 magic/total、vreg 匹配/替换值及来源。
`runtime_hooks` 中包含的显式改写、状态归一和 APK 视图切换/恢复都会在
`substitutions` 中记录。

参数按 JNI 签名校验：基本类型使用 JSON 整数/布尔/浮点数；引用参数使用 `null` 或单键
对象 `{"string": "..."}`（String）、`{"object": "named"}`（模型命名对象）、
`{"class": "internal/Name"}`（符号 Class）、`{"boxed": {"type": "I", "value": 3}}`
（包装类型）、`{"array": [...]}`（Object 数组）。可用 `target` 指定实例方法接收者，
省略时传符号 jclass（静态 native）。浮点参数按 AAPCS64 进入 v0..v7，整数/对象进入
x2..x7；超出寄存器槽位的调用明确停止。报告保留 `registered_natives`、每次调用的
`jni.return_value` 和 `jni.pending_exception`（对象按类和字段汇总）以及
`deferred_threads`。独立计划调用之间若存在 pending exception，CLI 会显式清空并记录
`jni-plan` 事件，这是研究边界而非 JVM 传播语义。格式和动作细节见
[Java/JNI 边界说明](stonemu/docs/jni-boundary.md)。

原生计划示例（函数名必须来自实际 ELF，不是内置接口）：

```json
{
  "schema": 1,
  "calls": [
    {"symbol": "exported_function", "args": [{"text": "example", "name": "input"}], "save_return": "result"}
  ],
  "outputs": [{"buffer": "input", "size": 8}]
}
```

调用只能选 `symbol` 或 `rva` 之一。`rva` 在这里表示 ELF VA，相对于 load bias，
不是文件偏移。参数支持整数、`text`、`hex`、`size` 和命名 buffer 的 `ref`。
计划中多次调用共享同一机器内存，但每次重置原生通用/浮点寄存器；整数结果取 `x0`。

### 批量执行和性能选项

`native`、`jni-call` 都可以重复指定 `--plan`。同一计划内的调用仍按顺序共享状态。
不同计划从各自进程完成初始化时的状态开始。默认使用一个进程，`--jobs N` 可分配多个进程。
每个进程只初始化一次，执行下一份计划前恢复[进程内快照](stonemu/docs/snapshots.md)。
多计划报告的 `runs` 按输入顺序排列。任一计划失败时命令返回 1，仍保留其他计划的结果。
每个进程各自占用内存，短任务可能受进程启动开销影响。客体的线程模型保持不变。

```powershell
py -3.10 -m stonemu jni-call 'workspace/build-a' `
  --plan 'a.json' --plan 'b.json' --plan 'c.json' --jobs 2 `
  --timer-1ms --report 'batch-001.json' --quiet
py -3.10 -m stonemu trace-summary 'batch-001.json'
```

- Windows 10 build 19041 及以上可加 `--timer-1ms`，执行期间临时请求 1 ms 计时周期。
  适合大量短调用，可能增加功耗。默认关闭，超时和指令预算保持生效。Python 可从
  `stonemu.batch` 导入 `timer_period`，用 `with timer_period():` 包裹整批调用。
- 执行命令默认使用 `report_schema=2`。每份报告只保留一份顶层 `substitutions`，每次调用和
  构造函数使用 `substitutions_end` 指向当时的历史末尾。可用
  `stonemu.reversing.call_substitutions(report, call)` 获取历史，多计划时传对应的单份 `run`。
  需要旧字段时用 `--report-format legacy`。Python `Machine` 默认保留原格式。
- `--report` 配合 `--quiet` 可以省去终端重复输出。`trace-summary` 支持两种格式和多计划报告，
  读取上限为 128 MiB。计划和配置的 JSON 读取限制仍为 8 MiB。

## 3. 字节码 VM 研究与原始 handler 执行

```powershell
py -3.10 -m stonemu extract 'D:\private\target.so' 'artifacts/compact-build-a'
py -3.10 -m stonemu scan-dispatch 'D:\private\target.so'
py -3.10 -m stonemu handlers-from-dispatch 'D:\private\target.so' `
  --table-rva 0x2d2180 --count 827 --vpc-register 21 `
  --adapter 'profile.json' `
  --source 'confirmed by this build native initialization and 827-entry regression' --output 'handlers-new.json'
```

最后一个命令的地址、数量和修正**只适用于匹配该 ELF 哈希的构建**。扫描只产出候选；
“指向可执行内存”不等于正确 handler。旧版原始表本身带逐项偏移，直接拿候选执行是错的。

执行 VM 要明确提供对应构建适配、runtime expanded dump、入口文件偏移和 DATA base。
例如回归用 tail 函数可在 CLI 中显式提供 helper：

```json
{
  "schema": 1,
  "helpers": {
    "0x5f": {"kind": "constant", "value": 0, "source": "explicit integer probe synchronization boundary"},
    "0x60": {"kind": "constant", "value": 0, "source": "explicit integer probe synchronization boundary"}
  }
}
```

```powershell
py -3.10 -m stonemu vm 'workspace/demo' --module module_name `
  --offset 0x57210 --data-base 0x1054 --args '[1,7]' --boundaries 'tail-boundaries.json' `
  --allow-integer-fp-bookkeeping --report 'tail-001.json'
```

`0x1054` 示例中的 `data_base` 是研究输入候选；**未证明完整 DATA 布局**。
框架不会自动将拟合候选投入任意函数。`--allow-integer-fp-bookkeeping` 明确绕过已确认的
FP 簿记函数，仅供已验证的整数探针，报告始终保留 `full_vm_equivalence=false`。
不带此选项时执行原始代码，遇到未知依赖就停止。

`disasm` 根据 handler 中可确认的前移量逐项输出 slot 和 native RVA；遇到未知步长立即停止，
不把缺省 16 字节假设当语义。它不是完整高层反编译器。

`vm` 默认 `--probe-mode auto`，只合并密集的大组入口。可选 `point` 逐地址探测或
`range` 覆盖入口所在范围并按 PC 分派。实际速度取决于地址分布和命中率。
默认报告保留最近 64 步，`--vm-full-trace` 额外输出完整 `vm_trace`。
Python `Vm` 为兼容原接口默认保留完整轨迹，可传 `full_trace=False` 只存最近 64 个整数对。
两种模式都独立检查 100,000 步上限。原生逐指令跟踪仍由 `--trace` 控制。

### 通用逆向分析工具

这些命令只依赖 ELF 解析和 Capstone，不含任何特定目标构建常量，可用于新旧版本差分和算法排查：

```powershell
py -3.10 -m stonemu strings 'D:\private\new-lib.so' --min-length 8 --max-count 500
py -3.10 -m stonemu native-disasm 'D:\private\new-lib.so' --symbol exported_function --count 64
py -3.10 -m stonemu xrefs 'D:\private\new-lib.so' --target 0x12340
py -3.10 -m stonemu scan-pattern 'D:\private\new-lib.so' --pattern 'aa bb ?? cc dd' --maximum 32
py -3.10 -m stonemu diff 'D:\private\old.so' 'D:\private\new.so'
py -3.10 -m stonemu trace-summary 'report.json'
```

`xrefs` 区分直接分支、ADRP 页引用、ADRP+ADD 和 ADRP+内存操作数引用；`scan-pattern`
支持十六进制字节与 `?`/`??` 通配符；`diff` 对比 soname/needed、导入/导出符号和布局计数；
`trace-summary` 汇总执行报告的调用、事件类别、导入提供者、替代项、Java 调用与探针。
所有扫描都有数量/长度上限，并以“原始字节和指令”输出，不编造高层语义。

## 4. 快照

```powershell
py -3.10 -m stonemu snapshot-import 'D:\private\old\manifest_cloud.json' 'artifacts/snapshot-a' `
  --so 'D:\private\target.so'
py -3.10 -m stonemu native 'workspace/build-a' --symbol exported_function `
  --snapshot 'artifacts/snapshot-a/manifest.json' --accept-unverified-snapshot
```

转换只给现有字节建立清单，不证明采集时 ELF 身份。工作区 load bias 必须与快照一致。
旧 manifest 缺失的权限、依赖、指针信息必须人工补足；失败不会隐式放宽。
格式和 Python capture/restore API 见 [快照说明](stonemu/docs/snapshots.md)。

## 验证边界

`verify-artifacts <workspace> --regression <plugin.py>` 运行外部回归插件；插件可读取
工作区和外部适配数据执行目标 ELF 原始 ARM64 handlers 的确定性验证。核心不内置目标特定
回归，插件结果仍是显式输入边界，不是真机重新采集，也不是完整请求签名流程。

通用测试覆盖 ELF 布局/基址、多库、APS2/RELR、TLS/IFUNC、非法访问、TB 刷新、
printf FP、VFS 目录/目录类 syscall、JNI 字段/异常/声明式模型/`call_native`、延迟线程、
快照、CLI、工件篡改、接口契约、严格/兼容模式，以及“同一合成 ELF 连续两次独立运行后
输出字节、全部映射内存字节和规范化机器报告字节完全一致”的确定性回归。报告不再包含
宿主 wall-clock 计时字段，因此可直接比较序列化后的报告字节。合成 ELF 由测试直接构造，
不需要交叉编译器或私有工件。

在完整的真实依赖链验证中，可以在合成环境 + 声明式 Java 边界下执行构造函数、
`JNI_OnLoad` 和公开 native 命令；返回结果仍是该声明式边界和合成环境下的 native 输出，
不能证明真机初始化、签名内容或协议正确。工作线程只记录为 `deferred_threads`，没有并发执行。

## 跨版本能力现状

当前框架把构建差异外置到 `--adapter`、`--environment`、`--java-model` 和工作区
`vfs_files`，核心不包含应用类名、dispatch 偏移或目标版本常量；通用 ELF/TLS/IFUNC/
链接器服务/JNI/VFS 与字节码 VM raw-handler 执行都可以服务不同工件，这构成了“接入第二版本
而不重写核心”的架构能力。但**当前没有经过验证的跨版本能力**：

- 只有一套真实目标 ELF 和一套设备依赖经过实测；没有第二套不同版本工件、配套 dump 或真实设备状态。
- 外部 profile/adapter 中绑定哈希的函数字节签名和回归数据只对应各自 ELF；不能直接证明
  对另一个版本有效。
- 新版若改变分发表、VM 寄存器/调用约定、模块格式、依赖 ABI、JNI 行为或环境状态，
  必须按 [新版工件接入流程](stonemu/docs/new-build.md) 提供新适配、证据和回归，不能称为自动兼容。
- 没有真实 ART/DEX 执行或完整设备验证；合成边界下返回的结果不能当作真机输出。

具体设计和新版接入：
- [分层、严格性与限制](stonemu/docs/architecture.md)
- [新版工件接入流程](stonemu/docs/new-build.md)
- [Java/JNI 声明式边界](stonemu/docs/jni-boundary.md)
- [快照格式与修正](stonemu/docs/snapshots.md)

输出报告可能包含调用参数地址、Java 方法和显式导出的数据，默认不应提交。
`workspace/`、`artifacts/`、`reports/`、`dist/` 已在本项目忽略。
