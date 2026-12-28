# Android 13 Native 平台

当前运行环境为 API 33、arm64-v8a。客体线程在各自的进程内串行调度，APK 的远程 Service 可在独立 ART 进程中运行。系统目录、设备和日志都在
模拟器内实现。不会读取宿主的同名文件、连接宿主 logd 或采集设备数据。

## 库的来源与生命周期

1. 创建工作区时，先解析主镜像和显式 `--dependency` 的 SONAME。
2. 递归检查 `DT_NEEDED`。同名库优先使用已有镜像，然后检查已绑定 APK，最后查找 SDK。
3. 工作区保存实际选用的 ELF、APK、时区数据、平台参数和动态库清单。加载时重验大小和 SHA256。
4. `dlopen` 先复用已加载镜像，支持模型库和未预载的 APK、SDK 库。SDK 文件按创建工作区时记录的
   哈希校验。若需要把工作区搬到缺少这些 SDK 文件的机器，可在创建时用 `--dependency` 预载。

`art-init` 可导入同一 Android 13 ARM64 构建的 ART APEX、类路径及原生依赖。
工作区以 SHA-256 校验平台文件，并以只读方式挂载。启动时加载 `libart.so` 的静态依赖。
ART 之后通过 `dlopen` 按需加载清单中的平台库。显式命名空间查询使用
`/linkerconfig/ld.config.txt` 的 `[system]` 段和文件可见性配置。准备好的工作区可离线重放。

ART 工作区与普通 SO 工作区使用独立的 ABI 绑定策略。ART 工作区优先使用 `art_bundle` 固定的 ELF 导出，
处理重定位、全局查找和指定句柄的 `dlsym`。SDK 的 `runtime_import_overrides`、`model_libraries`、
`data_symbol_models` 不会仅因哈希相同就注入 ART 进程。`free` 保留显式的客体内存所有权保护边界。
`__loader_*`、`dlopen`、`dlsym`、`dlerror`、`dlclose` 和 TLS 边界继续由 StonEMU 提供，供原生链接器完成装载。
ART 模式也不会安装 Python `EventLoop`、NDK Binder 回放或 Python `Assets` 对象。APK 资源通过原始的
`libandroid_runtime.so`、`libandroid.so` 和 JNI 句柄路径处理。缺少的原生导出会记录为未解析导入，
不会静默回退到 Python handler。普通 SO 工作区仍然可以显式声明这些模型。

采集命令支持 `--reuse` 和 `--framework-cache`，按设备给出的 SHA-256 复用已读取的文件。
早期导出的 ART 清单若引用了独立 Framework 缓存，可在 `art-init` 时提供
`--framework-cache`。新采集包已带有原生依赖闭包。创建 VM 的报告还会记录内核与平台模型的缺口。

ART 工作区使用客体线程调度，Bionic 的 `pthread_create` 和 `pthread_join` 通过 ARM64
`clone`、`exit` 和 futex 执行。所有线程共享同一 Unicorn 地址空间，各自保存寄存器、
栈、TLS、信号掩码和 `errno`。Linux futex 等待、按位唤醒、移队以及同步信号等待可挂起客体线程。
当全部可执行线程等待时，可推进客体时间至下一次超时。异步信号帧和跨进程线程仍待实现。
进程内检查点要求客体工作线程已退出。ART 诊断默认使用解释执行及 64 MiB Java 堆上限。

APK 正常启动路径执行真实 Framework 的 `Looper.loop()`、`MessageQueue.next()` 和原生
`android::Looper::pollOnce()`。`libandroid_runtime.so` 和 `libutils.so` 来自固定版本的 ART 导出包。
`native/kernel_core/src/io.rs` 提供 epoll 与 eventfd，`wait.rs` 和 `scheduler.rs` 处理阻塞、唤醒和客体时钟推进。`kernel/tasks.py` 负责宿主侧设备回调与跨进程等待。
主 Looper 进入无后续定时事件的等待时，`run` 可以停在 `epoll_idle`。超出声明的虚拟等待窗口则停在
`epoll_virtual_timeout`，保留等待中的系统调用与 CPU 上下文。两种边界都在报告的 `main_loop` 中记录。
`--loop-ms` 控制这段虚拟等待窗口，宿主时间和指令预算继续由 `--timeout` 与 `--instructions` 约束。
当前 CLI 会在上述边界生成报告并释放进程工作区。常驻会话的重新唤醒和跨应用进程调度需要进一步接入系统服务。
5. 新镜像登记 TLS 模块，执行新增重定位、IFUNC 和构造函数。
   客体回调继续使用原调用的栈和执行预算。重复打开增加引用计数，最后一次 `dlclose`
   后保留映射，重新打开可复用。尚未实现卸载析构、完整命名空间和模块 ID 复用。
6. `RuntimeCheckpoint` 支持在一次装载完成后保存状态。恢复更早的检查点会同时恢复
   镜像集合、符号索引、句柄、内存、日志与资源读取位置。磁盘快照仍要求相同镜像身份和基址。

SDK `lib64/` 还提供 `libEGL.so`、`libGLESv2.so`、`libGLESv3.so`、
`libnativewindow.so`、`libvulkan.so` 和 `libsqlite.so`。离线测试覆盖六个库各自的初始化，
以及 `sqlite3_libversion()` 返回 `3.32.2`。缺失的框架库会列在 `loader.missing_dependencies`
中。调用未解析函数时执行停止。当前没有 GPU 驱动，也未验证完整的数据库读写。

## libandroid.so 与框架依赖

新工作区通过 `DT_NEEDED` 或首次 `dlopen` 按需加载真实 `libandroid.so`。
没有依赖或调用时不会预载。StonEMU 继续提供 `ALooper_*`、`ASensor*`、`AChoreographer*` 模型，
绑定 APK 后还提供 `AAsset*`。SDK 按需补齐 `libactivitymanager_aidl.so` 和 `libutils.so`，
分别提供 `android::ActivityManager` 和 `android::String16` 的构造函数。
平台仅为 SONAME 和 SHA256 匹配的 SDK 镜像启用数据模型。默认环境下，仍有 5 个缺失的
强数据符号在重定位时分配零填充存储，报告中会记录 `data-symbol-model`。接入 JNI 后平台可初始化其中一个字段，其余四个仍需对应提供库。
构造函数执行成功不代表 Binder 服务、传感器或其他 Android 框架功能可用。

| 符号 | 已验证的提供方 | 使用范围 |
|---|---|---|
| `xmlFree` | `libxml2.so` | 指向 XML 释放函数的全局变量。使用前需确认函数指针有效 |
| `Region::INVALID_REGION` | `libui.so`，本次 Android 13 构建的 `libinput.so` 也有导出 | 图形区域对象，依赖对应构建的对象布局 |
| `IThermalStatusListener::descriptor` | `libpowermanager.so` | 热状态监听的 Binder 接口描述符，本次构建还需要 `android.hardware.power-V3-cpp.so` |
| `LayerMetadata` 虚表 | `libgui.so` | 需要匹配的图形依赖与可调用的虚函数 |
| `gAssetManagerOffsets` | `libandroid_runtime.so` | 接入 JNI 后，空槽写入 `AssetManager.mObject:J` 的模型字段 ID。只写入 SDK 数据模型或哈希匹配的已验证提供库 |

如需验证前三项，可使用同一系统构建的四个可选库。在 PowerShell 中将 `$libs` 指向本地库目录，
下面的命令只影响新建的测试工作区。检查 `substitutions` 里的 `data-symbol-model` 记录，
本次验证仅剩虚表和资源管理器偏移两项。新增的库也可能有未解析的函数，需按实际调用路径验证。

```powershell
py -3.10 -m stonemu init workspace/framework-check --so stonemu/resources/android/sdk33/lib64/libandroid.so `
  --dependency "$libs/libxml2.so" --dependency "$libs/libinput.so" `
  --dependency "$libs/libpowermanager.so" --dependency "$libs/android.hardware.power-V3-cpp.so"
py -3.10 -m stonemu boot workspace/framework-check --constructors --timer-1ms
```

旧工作区仍使用创建时的库清单和哈希。包内保留上一版平台配置以支持重放。
要使用新增库和属性，请从原始输入创建新工作区。

## 内存与框架回归

匿名、VFS 文件和 ashmem 支持原址扩缩、迁移、固定目标和保留源地址。
文件共享视图与普通 I/O 同步，`dup` 和 `fcntl` 复制的描述符共享打开状态，分别保存 `FD_CLOEXEC`。默认 SDK 保持 16 个按需加载的库。
可选测试可从本地目录选用同构建的框架库，独立检查每个数据符号的提供方和未解析函数。
详见[内存语义、性能测量与五组回归](api33-memory.md)。

## 文件与设备

| 路径 | 来源或行为 |
|---|---|
| `/proc/self/maps`、`/proc/<pid>/maps` | 打开时按客体已映射内存区域生成，包含权限、地址、模块路径和栈。未提交的虚拟地址保留区不在列表内 |
| `/proc/self/{stat,status,comm,cmdline}` | 使用客体 PID、UID、线程名和 `process_name`，可读取当前执行线程的状态 |
| `/proc/self/fd`、`/proc/self/task/<tid>` | 提供描述符链接与活动工作线程视图。支持绝对路径 `readlinkat` |
| `/proc/self/exe` | `readlink` 返回合成启动路径 `/system/bin/app_process64`，没有随包提供 ART 可执行文件 |
| `/proc/{cpuinfo,uptime,stat,meminfo}` | 从 CPU 数、客体时钟、内存预算和已映射字节生成简化值。空闲时间仅为合成值 |
| `/proc/mounts`、`/proc/self/mountinfo` | 从客体挂载表生成。ARM64 `statfs` 和 `fstatfs` 使用同一张表，文件系统空间和 inode 计数返回零 |
| `/dev/{zero,null,random,urandom}` | 零字节流、空设备和与 `getrandom` 共用的可重放随机源，随机数据只用于离线模拟 |
| `/dev/__properties__/` | 每次构建从合并后的属性生成 Android 13 只读属性区、上下文索引和序列号。使用一个合成上下文，短属性值最多 91 字节 |
| `/apex/com.android.tzdata/etc/tz/tzdata` | Android 13 初版的 IANA 2022a 数据，同时挂载到 `/system/usr/share/zoneinfo/tzdata`。后续时区规则变动未覆盖 |
| `/system/etc/fonts.xml`、`/system/fonts/` | 来自 Android Studio layoutlib Android 系统字体的真实字体集，包含可变 Roboto、Noto Sans CJK、Noto Serif、Droid Sans Mono、Noto Sans Symbols 与 emoji 等。由 `manifest.json` 的 `system_fonts` 哈希绑定并复制进工作区，支持中文和 `sans-serif`、`serif`、`monospace` 等通用族 |
| `/dev/socket/logdw`、`/dev/log/*` | 捕获客体日志。Python 可读取 `android.logcat.records`，CLI 使用 `--logcat`。最多保留 256 条 |
| `/dev/ashmem` | 支持设置和查询名称、大小、保护掩码、页范围 pin/unpin 与状态。单个区域最多 64 MiB。Unicorn 的共享映射即时互通，私有映射复制初值。没有跨进程传递或内存压力回收 |

工作区或环境提供的普通文件优先于平台资源。系统属性区由 `properties` 生成。
客体根目录的文件系统类型默认为 `ramfs`。API 33 为 `/dev`、`/proc`、`/sys` 分别提供
`tmpfs`、`proc` 和 `sysfs`。可用环境中的 `"mounts": {"/data": "ext4"}` 增加或覆盖挂载类型。
这些挂载点使用内存 VFS，文件系统元数据和挂载列表来自客体配置。
SDK 的合成属性包含 `ro.arch=arm64-v8a`、`ro.build.version.sdk=33`、
`ro.build.version.release=13`、`ro.product.cpu.abi=arm64-v8a`、`ro.product.model`、
`ro.product.manufacturer`、`ro.build.type=user`、`ro.build.tags=release-keys` 等。
可用环境文件的 `properties` 覆盖单个属性。
单独替换 `/system/build.prop` 只会改变文件读取结果。时区示例可保存为 `env.json`，
执行时指定 `--environment env.json`。

```json
{
  "properties": {"persist.sys.timezone": "Asia/Shanghai"},
  "process_name": "com.example.app",
  "cpus": 2,
  "pid": 1234,
  "uid": 10123,
  "clock_step_ns": 1000000,
  "allowed_socket_domains": [1, 2, 10],
  "host_network": true
}
```

- `clock_step_ns` 默认为 0，最大为 10⁹。每次 `clock_gettime` 或内置 Java 时钟读取时钟 1、4、6、7 后，
  对应的 `clocks_ns` 值递增指定纳秒数，首次推进记录 `clock-advance`。墙钟不随之推进。
- `offline_network` 默认关闭。开启后，在 `allowed_socket_domains` 已允许的套接字上，
  带目标地址的 `sendto` 系统调用返回 `-ENETUNREACH`（−101），并记录 `sendto-offline`。
  此设置不会开放套接字域，也不会连接宿主网络。
- `host_network` 默认关闭，开启后仍受 `allowed_socket_domains` 白名单限制；与 `offline_network`
  同时开启会被拒绝。允许 `AF_INET`（2）和 `AF_INET6`（10）时，`socket`、`bind`、`listen`、
  `accept`/`accept4`、`connect`、`sendto`/`recvfrom`、`getsockname`/`getpeername`、`shutdown`、
  `read`/`write`、`readv`/`writev`、`sendmsg`/`recvmsg`、`setsockopt`/`getsockopt` 会创建真实的
  宿主非阻塞 TCP/UDP 套接字，并由 `poll`/`ppoll`/`pselect6`/`epoll_wait` 报告宿主就绪状态。阻塞模式需要
  `native_threads` 调度器：等待期间挂起客体线程，按真实宿主时间等待并把经过时间计入客体时钟；
  单次 I/O 缓冲区和 iovec 总量上限均为 16 MiB，iovec 数量上限 1024。设置了
  `SO_RCVTIMEO`/`SO_SNDTIMEO` 时，超时后返回 `-EAGAIN`（连接超时返回 `-EINPROGRESS`）。
  `host_network` 会使用宿主网络和宿主解析器，结果不再具有离线确定性，也不能与活动主机套接字
  一起创建 `RuntimeCheckpoint`；没有该开关时继续保持离线模型。
- DNS 优先使用客体 VFS 中的 `/etc/hosts`；需要解析其他名称时，Bionic 的
  `/dev/socket/dnsproxyd`（以及抽象名 `dnsproxyd`/`/dev/socket/dnsproxyd`）会连接到虚拟
  `AF_UNIX` 流套接字代理，因此白名单还需包含 `AF_UNIX`（1）。代理接受 Bionic 的文本
  `getaddrinfo` 协议并转发到宿主解析器，按进程缓存成功结果，记录 `dns-host-query`；失败按
  Bionic 代理协议返回 `EAI_NODATA`。`gethostby*` 代理命令和其他宿主 Unix 套接字不会开放。

## APK 和资源

```powershell
py -3.10 -m stonemu init workspace/example --apk base.apk --library libexample.so `
  --split-apk config.arm64_v8a.apk --package-name com.example.app
py -3.10 -m stonemu boot workspace/example --report reports/example.json
```

- 普通 SO 工作区显式提供基础包和各分包。虚拟路径是 `/data/app/<package-name>/base.apk` 和同目录下的分包原文件名。
  默认名称为 `stonemu`。DEX 执行使用独立的 [ART 工作区](../../README.md#验证真实-art)。
- 工作区按 SHA256 固定输入。APK 最多 32 个，合计最多 512 MiB。读取基础包二进制清单的包名、版本、SDK 与应用元数据，并访问 `lib/arm64-v8a/` 与
  `assets/` 的选中条目，支持 ZIP 存储和 Deflate。重复库名报错，同路径资源后指定的分包优先。
  单库上限 128 MiB，单个资源上限 16 MiB，打开资源的总上限 64 MiB。
- 绑定 JNI 后，`Context.getAssets()` 会缓存独立的 `AssetManager`，也可以直接构造该类。可用 `AAssetManager_fromJava`
  取得管理器，用 `AAssetManager_open` 打开相对于 `assets/` 的路径。
  资源支持 `AAsset_read`、`AAsset_seek[64]`、`AAsset_getLength[64]`、
  `AAsset_getRemainingLength[64]`、`AAsset_getBuffer` 和 `AAsset_close`。
  `AssetManager.close()` 使同一对象的所有别名失效，已打开的资源可继续读取和关闭。
  再次调用 `getAssets()` 将创建新管理器。目前没有 Android 资源表、限定符筛选或完整 Java 框架。

## 事件与离线服务

用 `--environment environment.json` 为一次运行提供环境。下面的配置包含两个加速度样本和一个示例服务。

```json
{
  "clocks_ns": {"1": 0, "7": 0},
  "frame_interval_ns": 16666667,
  "network_info": {"type": 1, "type_name": "WIFI", "connected": true, "metered": false},
  "installed_packages": ["org.example.demo"],
  "sensors": [
    {
      "type": 1,
      "name": "Replay accelerometer",
      "min_delay_us": 10000,
      "events": [
        {"timestamp_ns": 10000000, "values": [0.0, 0.0, 9.81]},
        {"timestamp_ns": 20000000, "values": [0.5, 0.0, 9.8]}
      ]
    }
  ],
  "binder_services": {
    "demo": {
      "descriptor": "test.IDemo",
      "transactions": {
        "1": {"request_hex": "07000000", "reply_hex": "2a000000"},
        "2": {"oneway": true}
      }
    }
  }
}
```

### Java 服务

启用 `--builtin-models` 后，上例让应用看到已连接的 Wi-Fi 和一个额外包名。
省略 `network_info` 时 `getActiveNetworkInfo()` 返回 null。`getNetworkInfo(type)` 只返回匹配类型的记录。
配置只供离线查询，不会发起连接。线程调度、虚拟时间和持久化规则见 [JNI 内置模型](jni-boundary.md#4-平台对象与内置模型)。

### 传感器和显示

默认传感器清单为空。最多配置 128 个传感器和合计 65,536 条按时间排序的样本。
可选属性包括 `vendor`、`version`、`power`、`resolution`、`max_range` 和布尔值 `wake_up`。
最小间隔使用 `min_delay_us`，兼容旧名 `min_delay`，两者只能提供一个。
Java 的 `getSensorList(-1)` 列出全部传感器，`getDefaultSensor(type, wakeUp)` 同时过滤类型和唤醒标记。
样本回放使用 NDK 队列。
时间戳按 `CLOCK_BOOTTIME` 的纳秒计，未提供该时钟时使用单调时间。每条样本包含 1 至 16 个浮点数。
队列从启用时刻开始取样，`setEventRate` 按微秒过滤。ARM64 每条 `ASensorEvent` 为 104 字节。
`ALooper_pollOnce` 在客体时间内推进到事件或超时，返回队列标识、唤醒值 -1、回调值 -2 或超时值 -3。
负超时且无未来事件时也立即返回 -3。队列的 fd 只标记事件来源，不能用于通用文件读写。

在当前线程调用 `ALooper_prepare` 后获取 Choreographer。普通和延迟回调在后续帧执行。
API 33 的 Vsync 回调在回调期间可读取一条合成时间线，预期显示时间为下一帧，截止时间取帧间隔的 75%。
刷新率回调报告配置的固定帧间隔。每次轮询最多派发同一帧的 16 个回调。没有物理显示器、GPU 或 SensorService。

### Binder

仅当提供 `binder_services` 时，启用 `libbinder_ndk.so` 模型。服务查找立即返回，未声明的服务返回空。
通过 `AIBinder_Class_define` 和 `AIBinder_associateClass` 匹配描述符后，用
`AIBinder_prepareTransaction` 创建输入。上例事务 1 写入一个小端 Int32 值 7，返回 42。
事务 2 需要单向标志。请求、回复均为按 4 字节对齐的 Parcel 应用载荷，不含内核和接口令牌头。
每份载荷最多 1 MiB。模型支持标量、字符串、游标、强引用和快照。事务消费输入并清空其指针，
未知事务返回 -74，载荷或方向不匹配返回 -22。可配置非正整数 `status` 回放错误。
这些规则只供离线重放，未实现 Binder 驱动、跨进程 FD、死亡通知或系统服务发现。

## 参考源码

- [unidbg AndroidResolver](https://github.com/zhkl0228/unidbg/blob/8e3092839567c172b5bd958790c61f3f7f3276fa/unidbg-android/src/main/java/com/github/unidbg/linux/android/AndroidResolver.java) 和 [AndroidElfLoader](https://github.com/zhkl0228/unidbg/blob/8e3092839567c172b5bd958790c61f3f7f3276fa/unidbg-android/src/main/java/com/github/unidbg/linux/AndroidElfLoader.java) 的资源与依赖解析流程。
- Android Common Kernel 5.15 的 [字符设备](https://android.googlesource.com/kernel/common/+/android13-5.15/drivers/char/mem.c)、[proc 映射](https://android.googlesource.com/kernel/common/+/android13-5.15/fs/proc/task_mmu.c) 和 [ashmem UAPI](https://android.googlesource.com/kernel/common/+/android13-5.15/drivers/staging/android/uapi/ashmem.h)。
- Android 13 的 [bionic 属性区](https://android.googlesource.com/platform/bionic/+/android-13.0.0_r1/libc/system_properties/)、[时区查找](https://android.googlesource.com/platform/bionic/+/android-13.0.0_r1/libc/tzcode/bionic.cpp) 和 [liblog](https://android.googlesource.com/platform/system/logging/+/android-13.0.0_r1/liblog/logd_writer.cpp)。
- 数据来源与授权声明见 [SDK NOTICE](../resources/android/sdk33/NOTICE.md)。
