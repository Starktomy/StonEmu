# StonEMU

StonEMU 是一个基于 Unicorn 的离线 Android ARM64 模拟器。可以直接加载 `.so`，也可以从 APK 和 Split APK 中选择原生库，执行构造函数、调用导出函数或已注册的 JNI 方法。提供 Android 13 API 33 的真实 ART 运行环境后，还可以无界面启动 APK 的应用进程。

默认环境为 **Android 13 · API 33 · arm64-v8a**。StonEMU 提供系统库、虚拟文件系统和可重放的进程状态。应用提供自己的库、资源及所需的 Java 行为。运行过程无需连接设备。

[快速开始](#快速开始) · [加载自己的库](#加载自己的库) · [调用函数](#调用函数) · [读懂报告](#读懂报告) · [开发与验证](#开发与验证)

## 快速开始

以下命令在仓库根目录的 PowerShell 中运行。项目要求 CPython 3.10 或更高版本。从源码运行或安装时，需要 Rust stable、Cargo 和本机链接器。Windows 需要 MSVC C++ 构建工具和 Windows SDK。安装匹配平台和 Python 版本的预编译 wheel 后无需 Rust 工具链。详见 [Rust 虚拟内核](stonemu/docs/native-kernel-core.md)。

示例使用 Python 3.10。使用已激活的虚拟环境时，可将 `py -3.10` 换成 `python`。

```powershell
py -3.10 -m pip install .
py -3.10 -m stonemu doctor
```

`doctor` 检查 Unicorn 和 Capstone 的版本、SDK 资源的完整性，并执行 ARM64 加法和 `getpid` 系统调用。确认 `ok` 和 `kernel.getpid` 为 `true`、`kernel.backend` 为 `rust` 后，直接用仓库自带的 `libc.so` 查询 Android API 版本。

```powershell
py -3.10 -m stonemu init workspace/api33 --so stonemu/resources/android/sdk33/lib64/libc.so

py -3.10 -m stonemu native workspace/api33 --constructors `
  --symbol android_get_device_api_level --report workspace/api33/run.json --quiet

$run = Get-Content -Raw -Encoding UTF8 workspace/api33/run.json | ConvertFrom-Json
$run.calls[0].return_value
```

预期返回 **`0x21`**，即十进制 **33**。在这个示例中，`init` 会自动补齐 `libdl.so` 和 `ld-android.so`。可以用 `$run.runtime.auto_dependencies` 查看自动加入的系统库。

> `init` 需要一个新目录，`--report` 需要一个新文件名。再次运行时可以复用已有工作区，给报告换一个名字即可。

## 加载自己的库

### 独立 SO

将 `target.so` 换成目标 AArch64 共享库。`inspect` 只解析文件，`boot` 会按依赖顺序执行构造函数。

```powershell
py -3.10 -m stonemu inspect target.so
py -3.10 -m stonemu init workspace/so --so target.so
py -3.10 -m stonemu boot workspace/so --report workspace/so/boot.json --quiet
py -3.10 -m stonemu trace-summary workspace/so/boot.json
```

如果应用还依赖其他私有库，在创建工作区时为每个库追加一次 `--dependency path/to/libapp.so`。需要额外文件时，用 `--vfs-file '/data/local/tmp/input.bin=fixtures/input.bin'` 指定客体路径和本地来源。

### APK 和 Split APK

```powershell
py -3.10 -m stonemu init workspace/app --apk base.apk --library libexample.so `
  --split-apk config.arm64_v8a.apk --package-name com.example.app

py -3.10 -m stonemu boot workspace/app --logcat --report workspace/app/boot.json --quiet
```

- `--library` 填写包内 `lib/arm64-v8a/` 下的文件名。若主库在包外，可改用 `--so target.so --apk base.apk`。
- `--split-apk` 可省略或重复指定。分包内同名资源按参数顺序覆盖，多个包提供同名原生库时会报错。
- `--package-name` 设置虚拟安装路径和默认进程名，默认值为 `stonemu`。上例的基础包位于客体的 `/data/app/com.example.app/base.apk`。

工作区会读取基础包 `AndroidManifest.xml` 中可解析的包名、版本、SDK 和应用元数据，保存到 `apk_metadata`。虚拟安装路径仍由 `--package-name` 控制。

### 系统依赖与工作区

`init` 递归解析 ELF 的 `DT_NEEDED`，按 SONAME 优先使用已提供的镜像，再查找 APK，最后从 SDK 按需加载系统库。

| API 33 资源 | 加载方式 |
|---|---|
| `libc.so`、`libm.so`、`libdl.so`、`ld-android.so`、`libz.so`、`libc++.so`、`liblog.so` | 按需加载 |
| `libEGL.so`、`libGLESv2.so`、`libGLESv3.so`、`libnativewindow.so`、`libvulkan.so`、`libsqlite.so` | 按需加载。部分框架依赖缺失，未提供 GPU 驱动 |
| `libandroid.so`、`libactivitymanager_aidl.so`、`libutils.so` | 按需加载真实 ELF。StonEMU 提供 Looper、传感器回放、Choreographer 和 APK 资源模型，详见[框架依赖与限制](stonemu/docs/android-platform.md#libandroidso-与框架依赖) |

工作区保存选中的 ELF、APK、时区数据及平台配置，并在重新打开时核对大小和 SHA256。运行中的 `dlopen` 还可按需加载未预载的 APK 或 SDK 库。后者需要安装包中与工作区记录的哈希一致的 SDK 文件。

| 需求 | 用法 |
|---|---|
| 只使用自行提供的运行环境 | 创建工作区时加 `--runtime none` |
| 让旧工作区采用默认 API 33 环境 | 从原始输入新建工作区，保留旧清单供重放 |
| 设置时区、进程、时钟或虚拟文件 | 运行时加 `--environment env.json`，参见[合成环境示例](stonemu/examples/environment.synthetic.json) |
| 查看进程映射、系统属性、Ashmem 和资源访问的具体行为 | 阅读 [Android 平台说明](stonemu/docs/android-platform.md) |

### 验证真实 ART

从可通过 ADB 读取的 Android 13 ARM64 设备采集活动 ART APEX、启动类路径、启动镜像和递归依赖。
默认 ART 资源随仓库保存在 `stonemu/resources/android/sdk33/art/`，其中 `rootfs/` 保留设备的 `/apex`、`/system` 和 `/linkerconfig` 目录结构，`manifest.json` 固定完整运行环境的版本和哈希。普通 SO 工作区仍按需加载 SDK 的基础库。克隆仓库后可直接运行 APK，`art-install` 用于校验并更新完整导出，相关内容依照 SDK NOTICE 随 Python wheel 一起打包。
ADB 转发连接可用 `--shell-transfer` 通过 `adb exec-out` 复制文件，`--reuse` 会复用哈希匹配的旧导出文件。

```powershell
py -3.10 -m stonemu.runtime.collect_art --serial "DEVICE_SERIAL"
# 或安装已有的完整 Android 13 ART 导出
py -3.10 -m stonemu art-install reports/art-api33
py -3.10 -m stonemu art-init workspace/art
py -3.10 -m stonemu art-probe workspace/art --query-only --report reports/art-query.json --quiet
py -3.10 -m stonemu art-probe workspace/art --report reports/art-create.json --quiet
```

`--query-only` 初始化 ELF 后调用真实的 `JNI_GetCreatedJavaVMs`。创建测试接着调用
`JNI_CreateJavaVM`，成功后通过 ART 返回的 JNI 函数表查找 `java/lang/String`。
报告记录首次失败的阶段、客体日志、加载的镜像和系统调用。每次运行请使用新的报告路径。

可以给 `art-init` 提供 APK 及可选分包。ART 从 APK 的 DEX 查找指定的静态 `()I` 方法，支持在应用类加载器中通过 `System.loadLibrary` 加载随包提供的 ARM64 库，并通过真实 JNI 函数表回调 Java。

```powershell
py -3.10 -m stonemu art-init workspace/app-art --apk example.apk
py -3.10 -m stonemu art-probe workspace/app-art --entry 'com.example.Entry#run' --expect 42 `
  --report reports/app-art.json --quiet
```

`art-probe --framework` 还会调用设备版 `libandroid_runtime.so` 注册 Framework 原生方法，并准备真实的主 Looper。报告中的 `framework` 记录注册结果。

### 无界面启动 APK

```powershell
py -3.10 -m stonemu run example.apk --headless `
  --report reports/app-start.json --quiet
```

`run` 从随仓库提供的 ART 资源准备应用工作区。可通过 `--bundle` 选择其他完整导出。运行时创建 Framework 的 `ActivityThread`、`LoadedApk` 和 `ContextImpl`，执行 `Application.attachBaseContext`、当前进程中按 `initOrder` 排序的 Provider 以及 `Application.onCreate`，随后启动 Manifest 中的 Launcher Activity。

普通 APK 启动默认进入真实的 `android.os.Looper.loop()`。Framework 通过 `MessageQueue.nativePollOnce` 调用设备版 `libandroid_runtime.so` 与 `libutils.so`，客体通过 ARM64 系统调用使用虚拟 Linux 的 epoll、eventfd、futex 和线程调度。在全部可运行线程进入等待后，调度器推进客体单调时钟。`--loop-ms N` 配置主 Looper 的虚拟时间窗口，默认为 30000 毫秒。主 Looper 空闲或达到等待窗口上限时，报告记录 `epoll_idle` 或 `epoll_virtual_timeout`，并保留客体线程的等待状态。单次 native 调用仍受 `--timeout` 和 `--instructions` 限制。

`--loop-ms 0` 可用于只执行启动流程，`--application-only` 用于启动 Application。`--main-messages N` 派发最多 N 条已就绪的主线程消息，`--entry` 和 `--expect` 检查业务方法，`--activity-action` 执行指定生命周期操作。这些诊断入口默认采用有界执行。`--workspace` 可保留新建的工作区，后续使用 `art-probe --activity --loop-ms 30000` 重放。

默认启动通过 Binder 将 `ClientTransaction` 投递给原版 `ActivityThread`。应用可以在同进程内启动下一个 Activity 并接收结果，也可以绑定 Manifest 中声明在独立进程的 Service。两个进程各自运行 ART，通过客体 Binder 传递 AIDL 请求。Framework 的 `PackageParser` 解析基础和分包 APK，`PackageManager` 保存并返回由 Framework 对象预编码的 `ApplicationInfo`、`ActivityInfo`、`ServiceInfo` 和 `ParceledListSlice`。窗口通过 `IWindowSession` 获取布局和输入描述符，`libinput.so` 加载输入通道，`libgui.so` 通过原版 Looper 接收虚拟显示的 VSYNC。`libstonemu_events.so` 只提供 C ABI 桥接：客体原生线程调用原版 `InputPublisher`、`DisplayEventReceiver` 与 `BitTube`，通过建模的双向 `SOCK_SEQPACKET` 描述符发布输入和帧事件。

单 Activity 的实例状态恢复可通过 `--activity-action recreate` 验证。`art-ipc` 可单独验证独立 ART 进程之间的 Binder 回调和 FD 传输。

运行端到端验收可使用 `py -3.10 -m stonemu.tests.art_apk_acceptance --help` 查看构建参数。样例使用本地 SDK 33 ART 资源，检查首帧、延迟消息、两个 Activity 的窗口和销毁流程、远程 AIDL 调用及返回值 `42`。

可用 `py -3.10 -m stonemu.tests.art_api33 --help` 查看真实 ART 回归样例的构建参数。样例覆盖 Provider 顺序、资源、文件读写、主线程消息、`JNI_OnLoad` 及 Native 回调 Java。
`py -3.10 -m stonemu.tests.art_looper_api33 --help` 提供原生 Looper 专项回归，覆盖 IdleHandler、跨线程唤醒及 100 毫秒延迟消息，并检查实际 ARM64 epoll 调用。

`py -3.10 -m stonemu.tests.art_native_bindings_api33 --help` 提供 NDK 绑定专项回归，验证 APK 的 ARM64 代码通过真实 JNI 调用 `AAssetManager`、`ALooper` 和 Bionic 属性 API，并检查实际 ELF 提供方。

## 调用函数

### 原生函数与缓冲区

`native` 可以用 `--symbol` 指定主库导出函数，也可以用 `--rva` 指定 ELF 虚拟地址。运行地址等于加载基址加该虚拟地址。函数依赖初始化状态时加 `--constructors`，每次 CLI 执行都会重新构建运行环境。

若需传入字符串、分配缓冲区或连续调用多个函数，可以使用 JSON 计划。将下列内容保存为 `property.json`，复用快速开始创建的工作区。

```json
{
  "schema": 1,
  "calls": [
    {
      "symbol": "__system_property_get",
      "args": [
        {"text": "ro.build.version.sdk"},
        {"name": "sdk", "size": 92}
      ]
    },
    {"symbol": "atoi", "args": [{"ref": "sdk"}]}
  ],
  "outputs": [{"buffer": "sdk", "size": 3}]
}
```

```powershell
py -3.10 -m stonemu native workspace/api33 --constructors --plan property.json `
  --report workspace/api33/property.json --quiet
```

第一次调用把字符串 `33` 写入 `sdk`，第二次调用复用该缓冲区并返回 `0x21`。报告中的 `memory_outputs[0].hex` 应为 `333300`，最后一个字节是字符串结束符。

### Python API

在 Python 脚本中，`library_path()` 可以直接定位安装包自带的库。下面的代码与快速开始执行相同的查询。

```python
from stonemu.runtime import library_path
from stonemu.workspace import Workspace, create

create("workspace/python", library_path("libc.so"))
work = Workspace("workspace/python")
machine, android, loader = work.build()
loader.initialize(work.target)
entry = loader.images[work.target].address("android_get_device_api_level")
print(machine.call(entry))  # 33
```

### 定位构造函数超时

```powershell
py -3.10 -m stonemu boot workspace/app --constructor-instructions 2000000 --constructor-timeout 10 `
  --initialization-timeout 60 --profile-constructors --report workspace/app/startup.json --quiet
```

在报告的 `constructors` 中按 `image` 和 `rva` 定位入口。`stop_reason` 区分指令耗尽、单次超时和整批超时。`--profile-constructors` 额外记录每次耗时，会影响报告的逐字节复现。动态 `dlopen` 沿用调用方预算。

### JNI 与 Java 模型

对于导出 `JNI_OnLoad` 的库，先用 `boot --jni` 查看注册结果。需要应用 Java 回调时，在 `init` 或运行时用 `--java-model` 提供模型。

```powershell
py -3.10 -m stonemu boot workspace/app --jni --java-model java.json `
  --report workspace/app/jni-boot.json --quiet

py -3.10 -m stonemu jni-call workspace/app --java-model java.json --plan jni-plan.json `
  --report workspace/app/jni-run.json --quiet
```

配合 `--jni` 或 `jni-call` 使用 `--builtin-models`，可以启用 [Java 和 Android 内置模型](stonemu/docs/jni-boundary.md#4-平台对象与内置模型)，包括 Bundle、Intent、SharedPreferences、Handler 和部分系统服务。网络和传感器默认未配置，可通过 `--environment` 注入。绑定 APK 后，`Context.getAssets()` 与 `AssetManager.close()` 由平台提供。

`jni-call` 会执行构造函数和 `JNI_OnLoad`，再按类名、方法名和 JNI 签名调用已注册方法。模型与计划的格式见 [Java/JNI 指南](stonemu/docs/jni-boundary.md)。

### 批量执行与调试

同一计划内的调用共享内存。重复指定 `--plan` 可运行相互独立的计划，`--jobs N` 指定工作进程数。每个进程完成一次初始化，后续计划从[进程内快照](stonemu/docs/snapshots.md)恢复。

| 参数 | 作用 |
|---|---|
| `--trace` | 启用逐指令跟踪，保留最近的执行位置，会增加开销 |
| `--instructions N`、`--timeout S` | 设置调用的指令数和超时秒数，默认分别为 1,000,000 和 30 |
| `--strict-elf` | 拒绝 `p_filesz` 未覆盖到 `DT_NULL` 的 `PT_DYNAMIC`；默认按 bionic 兼容扫描并记录 `dynamic-table-overrun` |
| `--timer-1ms` | 在支持的 Windows 系统上临时请求 1 ms 计时周期，适合大量短调用 |
| `--logcat` | 将最近 256 条客体日志写入报告，正文可能包含应用数据 |
| `--report-format legacy` | 为依赖旧版重复字段的工具生成兼容报告 |

## 读懂报告

先看 `ok` 和 `error`，再根据问题查找对应字段。较大的报告可以用 `trace-summary` 汇总。

| 要确认的问题 | 报告字段与处理方法 |
|---|---|
| 还缺哪些依赖 | 查看 `loader.missing_dependencies`，核对 APK 的 ABI、分包和显式依赖 |
| 导入由谁实现 | 查看 `loader.bindings` 的 `provider`，区分 ELF、Android 模型和未解析符号 |
| 在哪里停止 | 查看 `constructors` 和 `calls` 中的错误及 PC，必要时用 `--trace` 重跑 |
| JNI 方法是否注册 | 对照 `registered_natives` 检查类名、方法名和签名，查看 `calls[].jni.pending_exception` |
| 哪些行为由模型提供 | 查看 `substitutions`、`deferred_threads` 以及动态装载的 `dynamic-library` 记录 |

默认采用严格模式。遇到未建模的系统调用、实际执行到的未解析函数或缺失的 Java 行为时会停止。环境文件可设置 `"mode": "compat"` 启用有限回退，报告会记录替代行为。默认情况下，超过 `max_events` 的事件只按类型计入 `events_overflow`。显式指定 `call(event_budget=...)` 时，超过调用预算或全局上限都会停止。详见[架构与执行限制](stonemu/docs/architecture.md)。

普通 SO 工作区默认串行执行客体线程。每个工作线程都有独立栈、TLS 和 JNIEnv。`sched_yield` 可调度一个就绪任务，`pthread_join` 和 `pthread_detach` 会执行尚未完成的入口并回收资源。ART 工作区使用自己的客体线程调度器和真实 JNI 表。客体文件和网络请求不会转发给宿主。**一次调用成功只说明该输入在当前环境下完成，真机行为仍需独立验证。**

## 分析工具与扩展

| 任务 | 入口 |
|---|---|
| 比较 ELF、查看字符串和 ARM64 指令 | `inspect`、`diff`、`strings`、`native-disasm`、`xrefs`、`scan-pattern` |
| 研究字节码 VM | `extract`、`scan-dispatch`、`handlers-from-dispatch`、`disasm`、`vm` |
| 接入新的 ELF 构建 | [构建适配与验证流程](stonemu/docs/new-build.md) |
| 配置传感器回放、帧回调和离线 Binder 事务 | [Android 平台配置](stonemu/docs/android-platform.md#事件与离线服务) |
| 分析 API 33 内存映射、框架依赖和初始化耗时 | [内核对照与五组 libandroid 回归](stonemu/docs/api33-memory.md) |
| 保存、恢复或导入快照 | [快照格式与 Python API](stonemu/docs/snapshots.md) |
| 扩展 CPU 后端、VFS、JNI 或调试器 | [接口定义](stonemu/interfaces.py) · [模块分工](stonemu/docs/architecture.md) |

`vm` 使用目标 ELF 的 ARM64 handler，需要匹配该构建的适配文件、已验证的分发表、运行时模块和 DATA 偏移。各命令的完整参数可用 `py -3.10 -m stonemu <命令> --help` 查询。

## 开发与验证

虚拟内核依赖 [Rust 宿主扩展](stonemu/docs/native-kernel-core.md)。源码运行和从源码构建 wheel 需要 Rust stable、Cargo 和本机链接器。安装预编译的对应平台 wheel 后无需 Rust 工具链。

**JNI 和 NDK 行为测试禁止直接调用 Python handler。** JNI 测试通过当前线程的 `JNIEnv` 函数表调用，NDK 测试通过客体函数入口执行。新增或修改测试时，请参考[测试规范与示例](stonemu/docs/jni-boundary.md#6-jni-与-ndk-测试规范)。

```powershell
py -3.10 -B -X utf8 -m stonemu.verify
py -3.10 -m pip wheel . --no-deps --wheel-dir dist
```

`stonemu.verify` 检查源码、运行 `doctor` 和通用测试。要验证特定工件，可同时传入 `--workspace` 与 `--regression plugin.py`，插件需提供 `verify(workspace)`。

工作区和报告可能包含原始二进制、调用参数、内存内容及日志。建议放在已忽略的 `workspace/`、`artifacts/` 或 `reports/` 下。SDK 资源的来源与分发条款见 [NOTICE](stonemu/resources/android/sdk33/NOTICE.md)。
