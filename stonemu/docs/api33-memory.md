# API 33 内存映射与 libandroid 回归

默认 SDK 保留 16 个库，按 `DT_NEEDED` 和 `dlopen` 加载。日常工作使用默认配置。
需要复现特定图形、输入或资源管理路径时，再向独立工作区提供同一 Android 13 ARM64 构建的依赖。
下面的测量使用 SDK 内的 `libandroid.so` 作为主镜像，SHA256 为
`9739faf8d8d8bf1890e416c12568df81b97ed4d5f68147e9dac9e6539a433ba7`。

## 实际阻塞点与性能

增加图形依赖后，首次失败发生在 `libui.so` 构造函数内。bionic 发出 ARM64 系统调用
216，使用 `MREMAP_MAYMOVE` 将读写匿名区从 4 KiB 扩到 8 KiB，随后扩到 16 KiB。
两次调用都能在原址完成。此处无需额外 SDK 库。真实 bionic 导出、原始 SVC 和
`syscall()` 导入的测试见 [test_mremap.py](../tests/test_mremap.py)。

在 Windows、Python 3.10.5、Unicorn 2.1.4 上，`runtime` 组有 1,192 次系统调用，
其中 1,126 次是 `mprotect`。以 `3396568` 为基线，对比 `9cb936e`，两边均在新机器实例中
初始化 3 次，计时仅覆盖 `loader.initialize("primary")`。两边均使用相同的区间计数和后端计数，
Windows 计时周期请求为 1 ms。文件读取、构建工作区和 ELF 重定位在计时区间外。

| 指标 | 优化前 | 优化后 |
|---|---:|---:|
| 构造耗时，秒 | 3.655 / 3.563 / 3.564 | 2.991 / 2.921 / 2.934 |
| 中位数，秒 | 3.564 | 2.934 |
| 翻译缓存显式全量刷新 | 2,262 | 15 |
| 后端权限变更 | 1,126 | 1,126 |
| 构造函数 / 事件 | 177 / 1,637 | 177 / 1,637 |

本机该阶段耗时下降约 17.7%。`Machine.protect` 现在只更新命中区间和相邻区间。
数据页权限仍交给 Unicorn 立即执行。涉及执行权限时保留翻译缓存失效，重复设置相同权限时跳过多余操作。
回归包含同一次客体调用中先写入、执行 SVC 降权、再次写入触发错误，以及替换已执行代码后调用新指令。
其他宿主、库版本或调用负载需要独立测量。

## 五组离线实验

| 配置 | 额外库 | 已初始化镜像 | 构造函数 | 数据占位 | 主库未解析函数 | 全部镜像未解析函数 | 缺失 SONAME |
|---|---:|---:|---:|---:|---:|---:|---:|
| `sdk` | 0 | 12 | 30 | 5 | 258 | 295 | 26 |
| `basic` | 4 | 16 | 48 | 2 | 227 | 334 | 27 |
| `graphics` | 14 | 26 | 112 | 1 | 103 | 240 | 38 |
| `runtime` | 28 | 44 | 177 | 0 | 79 | 1,129 | 81 |
| `direct` | 33 | 49 | 188 | 0 | 0 | 960 | 76 |

未解析函数按绑定到 `unresolved-trap` 的符号名去重，实际执行到这些入口时严格模式会停止。
已绑定到 StonEMU 平台模型的函数不在此列。缺失 SONAME 按所有已加载镜像引用的缺失库名去重。
以上均是该构建的观测值。库名相同的其他构建可能改变导出、构造顺序或依赖。

- `basic` 为 XML、Region 和温控描述符提供真实数据。具体来源见[符号对照表](android-platform.md#libandroidso-与框架依赖)。
- `graphics` 引入 `libui.so`、`libgui.so` 和匹配的图形依赖，解决 `LayerMetadata` 虚表。
  它的输入库组合与 `basic` 有区别，各组并非逐级包含。
- `runtime` 通过 `libandroid_runtime.so` 解析最后一个数据符号。实测初始化结束时
  `gAssetManagerOffsets.mObject` 在未接入 JNI 的测试中仍为 0。Android 13 在
  [register_android_content_AssetManager](https://android.googlesource.com/platform/frameworks/base/+/android-13.0.0_r1/core/jni/android_util_AssetManager.cpp#1529)
  中通过 `GetFieldIDOrDie` 设置该值，入口由
  [AndroidRuntime](https://android.googlesource.com/platform/frameworks/base/+/android-13.0.0_r1/core/jni/AndroidRuntime.cpp#1518)
  注册。绑定 StonEMU JNI 后，平台会在已识别的空槽写入 `mObject:J` 的模型字段 ID，并记录 `asset-manager-field`。APK 资源路径使用 `AAsset*` 平台模型。
- `direct` 在 `runtime` 基础上增加下表五个库。默认严格属性检查会停在
  `ro.vendor.redirect_socket_calls`，去掉网络库后 `libandroidfw.so` 在默认构造预算内未返回。
  仅此测试组显式提供合成属性值 `"0"`，将每个构造函数的指令上限从 100 万调至 200 万，
  超时仍为 10 秒。两项设置均记入报告。此组未执行 ART 注册、Binder 服务或 GPU 驱动。

| 提供库 | 匹配 `runtime` 组剩余主库导入的符号名 | 涉及路径 |
|---|---:|---|
| `libsensor.so` | 29 | 传感器、事件队列和 SensorManager |
| `libnativedisplay.so` | 23 | Choreographer、SurfaceTexture |
| `libnetd_client.so` | 11 | DNS、网络选择和 socket 标记 |
| `libandroidfw.so` | 9 | AssetManager2、资源配置和 OBB |
| `libminikin.so` | 7 | 字体与语言区域 |

可在 PowerShell 中运行下列命令。首条仅使用内置 SDK。其余组要求自行提供相同构建的本地库，
目录直接包含各个 `.so`。测试仅选择[配置中列出的库](../tests/framework_api33.py)，
每次构建独立的临时工作区，报告路径需尚未存在。

```powershell
py -3.10 -B -m stonemu.tests.framework_api33 --profile sdk --report sdk.json
$libs = "D:\fixtures\android13\lib64"
py -3.10 -B -m stonemu.tests.framework_api33 --profile graphics --lib-dir $libs --report graphics.json
py -3.10 -B -m stonemu.tests.framework_api33 --profile runtime --lib-dir $libs --repeat 3 --report runtime.json
py -3.10 -B -m stonemu.tests.framework_api33 --profile direct --lib-dir $libs --report direct.json
```

报告保存镜像哈希、实际数据提供方、未解析主库函数名、构造耗时、系统调用计数、迁移参数及缓存刷新次数。
测试检查初始化完成、五个数据绑定、各组预期占位集合、两次扩容的参数与返回地址及事件溢出。
`direct` 额外检查主库未解析函数列表为空。库加载器依然允许未执行的函数绑定到 trap。

## 内核对照和边界

对照 Android Common Kernel 的 [ARM64 通用系统调用号](https://android.googlesource.com/kernel/common/+/android13-5.15/include/uapi/asm-generic/unistd.h)、
[映射标志](https://android.googlesource.com/kernel/common/+/android13-5.15/include/uapi/linux/mman.h)
和 [mm/mremap.c](https://android.googlesource.com/kernel/common/+/android13-5.15/mm/mremap.c)。
unidbg 0.9.8 的 [ARM64SyscallHandler](https://github.com/zhkl0228/unidbg/blob/c4ced05858a7878f3c68f6df465ae02fa59f6759/unidbg-android/src/main/java/com/github/unidbg/linux/ARM64SyscallHandler.java#L1140)
展示了五参数分派和复制迁移，要求提供 `MAYMOVE`。StonEMU 也允许无标志原址扩缩，
并在变更前检查范围、权限、重叠和最终提交量。

| 调用 | 当前行为 | 已知边界 |
|---|---|---|
| [mmap / munmap](https://android.googlesource.com/kernel/common/+/android13-5.15/mm/mmap.c) | 4 KiB 页，匿名 `PROT_NONE` 稀疏预留。空闲的客体地址可用作映射提示，支持 ART 的低 4 GiB 分配。匿名和 VFS 文件可在预留区内定址替换 | `MAP_FIXED` 的目标须位于单个预留区，失败时保留原映射。释放可跨预留区和空洞。单次新映射上限 1 TiB |
| `mremap` | 匿名、VFS 文件和 ashmem 支持原址扩缩、`MAYMOVE`、`FIXED` 和等长 `DONTUNMAP`。旧长度为零时可复制共享视图。保留的匿名源区读零，私有文件源区从后备数据恢复，共享视图继续互通 | 源和已占用的目标各限单个预留区，移动内容需权限一致。拒绝重叠。扩容超过后备长度向上取整的页界返回 `-EOPNOTSUPP`。不模拟 `SIGBUS` 或 userfaultfd |
| [mprotect](https://android.googlesource.com/kernel/common/+/android13-5.15/mm/mprotect.c) | 先检查起始地址对齐，长度向上取整，执行共享文件写权限和 ashmem 掩码检查 | 仅模拟读、写、执行位。未启用 MTE 或保护密钥 |
| [msync](https://android.googlesource.com/kernel/common/+/android13-5.15/mm/msync.c) | `MS_SYNC` 按区间写回共享 VFS 文件。解除映射、替换页面和关闭描述符也触发相应写回 | 同一文件的共享映射、普通读写和截断使用同一份页数据。私有视图复制初值。无后台磁盘 I/O、锁页或跨进程同步 |
| [madvise](https://android.googlesource.com/kernel/common/+/android13-5.15/mm/madvise.c) | `DONTNEED` 只清零已提交的匿名页，`FREE` 保留内容并记录事件 | 无内存压力回收，不以清零模拟文件或 ashmem 的丢弃 |

地址分配参考 unidbg 的 [AbstractLoader.allocateMapAddress](https://github.com/zhkl0228/unidbg/blob/c4ced05858a7878f3c68f6df465ae02fa59f6759/unidbg-api/src/main/java/com/github/unidbg/spi/AbstractLoader.java#L93)。
StonEMU 优先沿用现有地址顺序以方便重放，在游标遇到占用或上限时按区间查找可用空洞。
源码见 [Machine](../core/machine.py) 和 [Android 内存系统调用](../android/memory.py)。

## 迁移时的宿主内存

Unicorn 后端为至少 8 MiB 的客体私有映射分配分段匿名缓冲，每段最多 2 MiB。
迁移时若复制区间均有可复用的后备页，先将这些页绑定到目标地址，成功后再释放源地址。
覆盖已有私有映射时也可保留其后备页用于失败回滚。共享映射沿用 VFS 或 ashmem 的缓冲。
保留私有源地址的 `DONTUNMAP`、没有完整可复用后备页的区间以及其他后端仍可能复制。
复制按 1 MiB 分块，原目标无法复用时回滚副本仍与覆盖量成正比。

在 Windows、Python 3.10.5、Unicorn 2.1.4 的独立进程中，写满 96 MiB 匿名读写区，
紧邻处预留一页，再用 `MREMAP_MAYMOVE` 增长一页。通过 Windows `GetProcessMemoryInfo`
读取迁移前后的 `PeakWorkingSetSize`。在 `155a1a5` 上由 118.55 增至 216.60 MiB，
在 `185d50e` 上由 120.72 增至 121.72 MiB。该结果只覆盖这一负载。
[映射回归](../tests/test_mappings.py) 分别验证分块临时分配、页面复用、故障回滚和检查点。

## 构造函数诊断

`Loader.initialize(..., timeout=10, max_instructions=1_000_000, total_timeout=None, profile=False)`
分别限制单次执行和整批时间。CLI 默认沿用 `--timeout`、`--instructions`，可通过
`--constructor-timeout`、`--constructor-instructions` 和 `--initialization-timeout` 单独调整。
报告中的 `stop_reason` 可取 `instruction_budget`、`timeout`、`initialization_timeout` 等。
启用 `--profile-constructors` 后每个启动构造函数会带 `elapsed_ms`。动态装载与调用方共享预算，
中断时可查看 `dynamic_constructor` 指向的镜像和入口。
