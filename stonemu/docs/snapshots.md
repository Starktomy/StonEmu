# 快照格式与修正

schema 1 的快照只描述明确给出的内存字节；不是整个 Android 进程或任意线程恢复格式。
示例地址全为合成测试，不是特定目标的偏移。

```json
{
  "schema": 1,
  "format": "stonemu-snapshot",
  "provenance_status": "unverified-legacy-source",
  "source": "采集材料及核对方法的说明",
  "images": {
    "primary": {"sha256": "这里必须是实际ELF的64位小写SHA256", "base": "0x40000000"}
  },
  "regions": [
    {
      "base": "0x60000000",
      "size": 4096,
      "permissions": 3,
      "file": "region-0000.bin",
      "sha256": "这里必须是该文件的实际SHA256",
      "fixups": [{"offset": 0, "expected": "0x1110", "value": "0x2220", "reason": "具体指针来源与迁移证据"}]
    }
  ]
}
```

`permissions` 是 Unicorn 权限：读 1、写 2、执行 4。新映射必须 4KiB 对齐。
覆盖已加载 ELF 的区域必须带 `overlay_image`，并完全落在该镜像的有效 LOAD 和当前映射内；
不能借 overlay 写进另一个库或 harness。权限不能比已加载镜像更宽。

restore 先验证所有文件哈希、长度、映射冲突、镜像身份、基址和 fixup expected，
再开始改变机器。绝不进行启发式全局指针重定向。修改后的字节是明确替代，源文件哈希仍
指原始文件；`fixups` 记录变化。重叠区域和重复 fixup 拒绝。

`provenance_status=verified-source` 是使用者经过独立核对后的声明，不是签名认证机制；
SHA256 只证明当前字节与清单一致，不能自行证明采集来源。其他状态需要在 CLI 显式加
`--accept-unverified-snapshot` 或 API 传 `allow_unverified=True`。

## Python API

```python
from stonemu.workspace import Workspace
from stonemu.snapshot import restore, capture

work = Workspace("workspace.json")
machine, android, loader = work.build()
restore("snapshot/manifest.json", loader, allow_unverified=True)
image = loader.images[work.target]
value = machine.call(image.address("已核对的导出函数"), [1, 2])
# 只捕获自己确认需要的 Region 列表，避免保存无关数据。
capture("new-snapshot", loader, [machine.regions[-1]], provenance="本次实验的确切来源")
```

capture 的目标必须是新目录；输出标记 `emulator-capture`，不冒充设备快照。
调用前仍要提供合适的对象参数和状态。线程寄存器、Android TLS/Java handles、信号/线程/
FD/zlib 的宿主模型状态不在该格式中自动序列化。

## 在同一进程中重复运行独立计划

`RuntimeCheckpoint` 用于已经完成初始化的 native 或 JNI 会话。它保留原机器和回调所属对象，
恢复 CPU 上下文、映射布局与权限、内存、分配记录、加载器、事件、Android 环境、JNI 对象、
VFS 与打开的文件描述符、随机数状态和内置探针。不可变文件字节与 ELF 可复用。
全零内存块在恢复时通过新建映射重建。快照不写入磁盘，也不能跨进程传递。

```python
from stonemu.workspace import Workspace
from stonemu.snapshot import RuntimeCheckpoint

work = Workspace("workspace.json")
machine, android, loader = work.build()
loader.initialize(work.target)
entry = loader.images[work.target].address("exported_function")
start = RuntimeCheckpoint(loader)
first = machine.call(entry, [41])
start.restore()
second = machine.call(entry, [42])
```

在调用结束、没有未完成的批量更新且尚未附加 VM 模块时捕获或恢复。使用 JNI 时，
把创建的 `Jni` 实例保存在 `android.jni`，在加载 Java 模型、执行 `JNI_OnLoad` 后捕获。
恢复后重新从机器或环境对象获取字典和文件记录。自定义回调闭包持有的外部可变对象、
外部资源和用户直接通过原始 Unicorn 接口安装的钩子不在恢复范围内。
并行批处理为每个工作进程独立创建工作区实例和快照。

## 旧 manifest 转换

`snapshot-import` 读取旧 `base/regions`，重新计算哈希并复制字节；默认非 overlay 区域
仅 RW，不推断执行权限。不会沿用旧 collector 中的硬编码上下文，也不启动 collector。
完整旧云快照常包含未供应依赖库、相邻页/BSS、旧 libc/JNI 指针，必须先清理清单并
逐项核对。一次转换成功不意味着后续调用可以执行。
