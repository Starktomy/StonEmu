# Java/JNI 声明式边界

普通 SO 工作区通过显式 Java 模型提供 JNI 行为。`art-probe` 使用独立的 Android 13 ART 工作区和客体 JNI 表。
此文说明普通 SO 工作区的接口。JNI 基础表模型在
`android/jni.py`，具体构建用到的 Java 类、命名对象和方法返回值由工作区的外部 JSON
（`--java-model`）声明，并在 `init` 时复制到工作区、按 SHA256 校验。未知方法、未知
对象或非法参数都会停止，不会返回猜测的零值/null。

## 1. Java model JSON

```json
{
  "schema": 1,
  "source": "provenance and boundary statement; synthetic values are marked",
  "objects": {
    "plugin_classloader": {
      "class": "java/lang/ClassLoader",
      "model": "class_loader"
    },
    "example": {
      "class": "test/Thing",
      "fields": {
        "name": {"type": "string", "value": "alpha"},
        "count": 7,
        "child": {"type": "object", "object": "other"}
      }
    }
  },
  "methods": [
    {
      "class": "test/Api",
      "name": "getThing",
      "signature": "()Ltest/Thing;",
      "static": true,
      "action": {"kind": "return_object", "object": "example"}
    }
  ]
}
```

- `objects` 名称在模型内唯一；`model` 目前支持 `plain`（默认）和 `class_loader`。
  `class_loader` 对象支持 `loadClass`/`findClass`，返回符号 Class 句柄并记录
  `java-classloader` 替代，不初始化 DEX。
- 对象字段值支持 64 位整数/布尔、`{"type":"string","value":"..."}`、`{"type":"object","object":"..."}`、
  `{"type":"bytes","value":"<hex>"}`（`byte[]`）、`{"type":"object_array","objects":[...]}`、
  `{"type":"int_array","values":[...]}`（`int[]`）、`{"type":"long_array","values":[...]}`（`long[]`）、
  `{"type":"float","value":1.5}`（binary32）以及 `{"type":"double","value":2.25}`。
  `static_fields` 接受同样的值类型，并可通过 `SetStatic*Field` 在运行中修改。
- 顶层可选 `class_hierarchy` 对象声明类继承/接口关系，例如
  `{"com/example/Sub": ["com/example/Base", "java/lang/Runnable"]}`。校验会拒绝自引用、
  环和空父类列表；声明后 `IsAssignableFrom`/`IsInstanceOf` 支持传递闭包、接口和对象数组
  协变。按源类声明的父类和接口判断可达性。除同类、Object 和数组的内建规则外，
  未声明的源类会报 `JNI class hierarchy not supplied`。
- 顶层可选 `stack_trace` 对象设置 `{"class":"...","method":"...","file":"...","line":-2}`，
  用于配置 `Thread.getStackTrace` 返回的合成单帧；未提供时使用通用默认帧
  `synthetic/NativeEntry` / `invoke` / `NativeEntry.java` / `-2`。
- 方法键是 `(class, name, signature, static)`，签名必须是合法 JNI 描述符。同一方法键
  只允许一条无条件方法，或若干带 `when` 条件的方法；多条无条件重复仍拒绝。动作类型：
  - `return_object`：返回命名对象（首次使用时创建并缓存）。
  - `constant`：返回布尔或 64 位整数。
  - `string`：创建 Java String 并返回句柄。
  - `field`：返回实例对象上同名字段的句柄/整数。
  - `store_fields`：把指定参数下标写入实例字段（用于 `<init>` 等）。
  - `class_array`：返回 `Class[]` 数组。
  - `parameter`：原样返回指定参数。
  - `bytes`：返回指定十六进制内容的 `byte[]`。
  - `int_array` / `long_array`：返回 `values` 指定的 `int[]` / `long[]`。
- 方法可带可选 `when` 条件列表（1..16 项），用于在同一个方法键下按实参返回不同真实
  设备值。每项为 `{"index": 参数下标, "equals": 值}` 或
  `{"index": 参数下标, "in": [值, ...]}`；条件按文档顺序匹配，无条件条目作为最后兜底；
  没有条目匹配时抛出 `Java model method has no matching condition`，不会猜测默认值。
  条件参数支持整数/布尔类型、`Ljava/lang/String;`（按 Java String 文本比较）以及
  `F`/`D`（按有限浮点数值比较，`F` 先按 binary32 舍入），其他引用类型或数组参数
  必须显式扩展模型。示例：
  ```json
  {"class": "test/Dev", "name": "query", "signature": "(I)Ljava/lang/String;", "static": true,
   "when": [{"index": 0, "equals": 135}],
   "action": {"kind": "string", "value": "captured-device-value"}}
  ```
- `methodID`/`fieldID` 的请求记录在 `java-method-id`/`java-field-id` 事件，实际方法调用
  记录在 `java-call`（含受限 `arguments` 摘要）；内置支持的通用方法包括 String 长度、包装类型
  构造/拆箱/`valueOf`、HashMap 基础操作、Object/Class `getName`、Object `getClass`、
  `java/lang/Thread` 的 `currentThread/getName/setName/getId/getPriority/getStackTrace`
  以及 `java/lang/StackTraceElement` 的 `getFileName/getClassName/getMethodName/getLineNumber`。
  Thread 栈是合成的单帧边界（目标 JNI 入口的合成帧），不是真实 ART 栈。

## 2. 已建模的 JNI 行为

- 字符串 modified UTF-8/UTF-16、对象数组、基础类型数组、区域复制、元素锁定以及
  `GetStringCritical`/`ReleaseStringCritical`、`GetPrimitiveArrayCritical`/
  `ReleasePrimitiveArrayCritical`（如实返回副本并在 `isCopy` 写 1，释放时按 mode 提交/丢弃）。
- 直接缓冲区：`NewDirectByteBuffer` 检查地址范围已映射，`GetDirectBufferAddress`/
  `GetDirectBufferCapacity` 返回声明的地址和容量（非直接缓冲区返回 0/-1）。
- 引用辅助：`NewGlobalRef`/`NewLocalRef`/`NewWeakGlobalRef`、`Delete*Ref` 与
  `GetObjectRefType`。显式创建的局部、全局和弱全局引用分别返回 1、2、3，空引用和已删除
  的别名返回 0。删除别名不会释放会话中的原始对象，弱引用不会被 GC 自动清除。
- `GetFieldID`/`GetStaticFieldID` 与对应 Get/Set，支持 Object/基本类型字段和静态字段；
  浮点字段通过 `s0/d0` 返回/读取。
- `NewObject`（`NewObjectA/V`）、`AllocObject`、`Call*Method`（直接、`V`、`A`）、
  `NewStringUTF/NewString`、`RegisterNatives/UnregisterNatives`（仅注册已有可执行地址）。
- pending exception：`Throw`、`ThrowNew`（读取 modified UTF-8 消息）、
  `ExceptionOccurred/Check/Clear/Describe`；`FatalError` 直接停止。
- 单线程模式下 `MonitorEnter/Exit` 返回成功；超出范围的 JNI 操作仍明确停止。

## 3. `Jni.call_native` 与 `jni-call` 计划

```python
from stonemu.android.jni import Jni

jni = Jni(machine, single_thread=True)
jni.load_model(document)
result = jni.call_native("test/Native", "inc", "(I)I", [41], timeout=10, max_instructions=1_000_000)
```

`call_native` 只接受已通过 `RegisterNatives` 或原生注册进入 `jni.natives` 的方法。
它按描述符校验 `args` 并布置寄存器：`x0 = JNIEnv*`，`x1 = jclass`（默认）或 `target`
指定的接收者对象，其余整数/对象参数按顺序进入 `x2..x7`，浮点参数按顺序进入 `v0..v7`。
超出 `x7`/`v7` 的参数按 AAPCS64 顺序写入 `[sp+0]` 起的 8 字节栈槽（整数与浮点共用栈槽
递增顺序），最多 64 个参数。`Machine.call_nested` 同样支持超过 8 个参数落栈，并可用
`("x", int)`、`("f", float)`、`("d", float)` 显式指定通用/浮点寄存器组。返回基本类型按 JNI
宽度解码（`I` 符号扩展、`J` 有符号 64 位、`F/D` 从 `s0/d0` 读取），引用返回值解析为
`describe_handle` 汇总；若句柄不在当前符号对象表内会报错。

返回字典包含：

- `ok`、`class`、`method`、`signature`、`native_address`；
- `arguments`（按签名校验后的摘要）、`return_descriptor`、`return_value`；
- `pending_exception`（存在时按类/字段/字符串句柄汇总，否则 `null`）；
- `machine_report`（该次 Unicorn 调用的机器报告）。

CLI `jni-call` 读取的计划 JSON：

```json
{
  "schema": 1,
  "source": "declared research plan; synthetic inputs marked",
  "calls": [
    {
      "class": "test/Native",
      "method": "sum",
      "signature": "(I[Ljava/lang/Object;)Ljava/lang/Object;",
      "args": [7, {"array": [
        {"string": "x"},
        {"boxed": {"type": "I", "value": 5}},
        {"object": "named_object"},
        null
      ]}]
    }
  ]
}
```

引用参数格式：

| 计划值 | 含义 |
|---|---|
| `null` | JNI null 引用（0） |
| `{"string": "text"}` | 创建 Java String，最多 1 MiB |
| `{"object": "name"}` | Java model 中的命名对象 |
| `{"class": "a/B"}` | 符号 `java/lang/Class` 句柄 |
| `{"bytes": "00ff"}` | 连续十六进制编码的 `byte[]`，解码后最多 1 MiB |
| `{"handle": "0x1234"}` | 复用当前会话已有的对象句柄，按声明类或数组类型校验。示例地址需换成会话内的有效值 |
| `{"boxed": {"type": "I", "value": 5}}` | 包装类型，`type` 为 `Z/B/C/S/I/J/F/D` |
| `{"array": [...]}` | Object 数组，元素递归使用本表格式（最多 4 层） |

实例 native 可在调用对象上加 `target` 字段指定接收者引用（例如 `{"object": "name"}`）；
省略 `target` 时传递符号 jclass。

可选的 `activate_runtime_hooks` 是字符串列表，在本次 native 调用前按顺序激活工作区
adapter 声明的 runtime hook（未知 hook 或 adapter 未提供时直接失败）；未激活前 hook
不安装探针。`return_value` 的对象摘要中，HashMap 最多列出 64 个字符串键条目，用于
检查返回值字段，但摘要本身仍是研究工具输出，不等同于真机或服务端校验。

计划限制 1..1000 次调用；每次调用后 CLI 把带 `jni` 字段的机器报告追加到
`report["calls"]`。如果上一次调用留下 pending exception，下一次调用前 CLI 会显式清空
并追加 `jni-plan` 事件 `action=clear-pending-exception`；这是研究工具对独立调用的边界
处理，不是 ART 的异常传播规则。`JNI_OnLoad` 若返回不支持的版本或留下 pending
exception，CLI 会失败并保留 `jni_onload_pending_exception`。

## 4. 平台对象与内置模型

`--builtin-models` 配合 `--jni` 或 `jni-call` 启用内置模型。显式 Java model 中的同签名方法优先。
可选的 JCA 依赖用 `python -m pip install ".[jca]"` 安装。

### 方法和数据

- 实例方法按接收者类型和完整 JNI 签名查找。非虚调用检查声明类，构造函数仅在当前类中查找。
  内置层级与 Java model、Python 选项 `class_hierarchy` 合并，拒绝继承环。会话内复用方法 ID 和签名，
  注册方法或加载模型会清除继承查找缓存。嵌套 native 调用使用当前线程的栈和 JNIEnv。
- `Bundle` 和 `Intent` 按类型保存字符串、布尔值、int、long、字节数组和嵌套 Bundle。
  类型不匹配的 getter 返回默认值。`Bundle.get()` 会装箱基本类型，`Intent.getExtras()` 返回浅拷贝。
  报告中的 Bundle 和偏好值保留类型，最多列出 64 项。
- `SharedPreferences` 使用客体 VFS 下的 `<data_dir>/shared_prefs/<name>.xml`。
  支持 string、boolean、int、long 和 float，单文件最多 1 MiB。可读取旧 JSON，下一次成功写入时转为 XML。
  `commit()` 和 `apply()` 均同步写入内存文件。只读文件写入失败，未知格式拒绝打开。
  监听器在主线程接收变更，目标 SDK 至少为 30 时清空非空文件会通知空键。快照恢复会回滚这些状态。

### 界面和队列

- `Activity.runOnUiThread` 在主线程直接调用，在工作线程投递到主队列。Fragment 事务的 `commit()`
  先入队，调用 `executePendingTransactions()` 执行。`commitNow()` 立即执行。
  支持按标签和容器 ID 查询、替换、移除以及 `popBackStackImmediate()`。只追踪关联和事务状态，
  不渲染界面，也不自动运行完整 Activity 或 Fragment 生命周期。
- `Looper.getMainLooper()` 首次访问时绑定主队列。`myLooper()` 在尚未绑定 Java Looper 的线程返回 null。
  `Handler.post` 和 `postDelayed` 按客体单调时间排序，可用 `removeCallbacks` 取消。
  `Looper.loop()` 每轮最多执行 256 个已到期的 Java 回调，空闲时返回。
  每个 Looper 最多保留 4096 条消息。同线程的 `ALooper_pollOnce` 也可派发一条 Java 消息。
- `HandlerThread` 启动前和退出后 `getLooper()` 返回 null。同时最多启动 256 个。
  通过 `sched_yield` 或 Python 的 `android.run_deferred_threads()` 调度到期的任务。
  每轮保留 Java 线程对象、线程 ID 和队列，重新创建原生栈、TLS 和 JNIEnv。
  `quit()` 丢弃队列，`quitSafely()` 仅保留已到期的回调。回调需要已注册的方法或显式模型。

### 系统服务和时间

用 `--environment` 提供[离线环境](android-platform.md#事件与离线服务)。
Python 调用 `install_builtin_models(..., options=...)` 时，同名服务配置优先于环境文件。

- 未提供 `network_info` 时没有活动网络。未提供 `sensors` 时清单为空。
  Java SensorManager 和 NDK 默认使用同一份清单。Python 选项 `sensors` 仅覆盖 Java 清单。
- `Runtime.availableProcessors()` 默认使用客体 CPU 数，`Binder.getCallingUid()` 使用客体 UID。
  允许通过 `available_processors`、`calling_uid` 覆盖。包管理器只认识当前应用和
  `installed_packages` 中列出的包名。额外包只有简化的独立记录，未知包产生待处理的 `NameNotFoundException`。
- `System.nanoTime()` 和 `uptimeMillis()` 使用单调时钟 1。`elapsedRealtime*` 使用启动时钟 7，
  缺失时使用时钟 1。`currentThreadTimeMillis()` 读取配置的时钟 3，未配置时返回 0。
  `SystemClock.sleep()` 只推进客体时间，包括墙钟和 VFS 时间，线程 CPU 时间保持不变。
  `System.currentTimeMillis()` 读取客体墙钟，未提供 `wall_time_ns` 时每次读取后推进 1 毫秒。

### 资源

绑定 JNI 时，平台为 `android/content/res/AssetManager.mObject:J` 登记字段。
同一个 Java 对象的不同引用共享字段和关闭状态。绑定 APK 后，`Context.getAssets()` 获取管理器，
`AAssetManager_fromJava` 检查当前线程的 JNIEnv 和对象归属。字段 ID 和管理器令牌仅在模拟器会话内有效。
详见 [APK 和资源](android-platform.md#apk-和资源)。

## 5. 限制

- 对象生命周期是会话级句柄，不模拟 ART 局部/全局引用计数或 GC。
- 仅按名称和精确 JNI 签名分派，不做 Java 语言级重载选择或类型转换。严格模式下未注册方法直接停止。
  `GetPrimitiveArrayCritical` 返回的是带 `isCopy=1` 的副本，不是 ART 锁定的原始数组内存。
- Java model 的动作是显式边界值；修改模型会改变 native 分支结果，因此报告中始终保留
  model 的 SHA256、来源和 `environment_complete=false`。
- 没有 ART/DEX、真实传感器/网络/ContentProvider 或并发线程调度。

## 6. JNI 与 NDK 测试规范

**测试 Java 模型或 NDK 接口的行为时，禁止直接调用 Python handler。**
这条规则也适用于测试辅助函数、工作线程和嵌套回调。直接调用会跳过部分参数传递和返回值编码，
即使函数表槽位、线程环境或浮点寄存器有误，测试也可能通过。

| 测试目标 | 调用方式 |
|---|---|
| Java 实例方法或静态方法 | 使用 [JavaCalls](../tests/java_calls.py) 的 `self.call()`、`self.static()`，已有 JNI 会话可用 `call_java()`。这些工具通过 `FindClass`、`GetMethodID` 或 `GetStaticMethodID` 查找方法，再调用 `Call*MethodA` |
| 非虚调用、普通变参、`va_list` 或特定 JNI 槽位 | 使用 `method_id()` 和 `table_call()`，或直接从当前线程的 `JNIEnv` 读取函数地址并执行。按待测路径检查寄存器、栈参数或异常 |
| 已注册的 native 方法 | 使用 `jni.call_native()` 调用客体入口 |
| NDK 接口 | 用 `android.resolve(name)` 等方式解析客体入口，再用 `machine.call()` 执行。已在客体回调中时使用 `machine.call_nested()` 和 `machine.nested_stack_pointer()` |

测试可以用 `jni.object()`、`jni.string()` 准备数据，用 `jni.register()` 注册回调，也可以在调用后检查模型状态。
执行待测行为时，不得从 `jni.handlers` 或 `android.functions` 取出函数直接执行，也不得直接调用
`jni._invoke()`、`jni.dispatch()` 或 `jni._builtin_invoke()`。代码审查时，遇到这类调用应要求改用上表中的入口。

下面的测试通过 JNI 写入并读回负整数，同时检查类型不匹配时返回的默认值。

```python
from stonemu.tests.java_calls import JavaCalls


class BundleTests(JavaCalls):
    def test_signed_int_and_long_default(self):
        bundle = self.j.object("android/os/Bundle")
        key = self.s("count")
        self.call(bundle, "putInt", "(Ljava/lang/String;I)V", key, -7)
        self.assertEqual(self.call(bundle, "getInt", "(Ljava/lang/String;)I", key), -7)
        self.assertEqual(self.call(bundle, "getLong", "(Ljava/lang/String;J)J", key, 42), 42)
```

涉及参数布局或浮点返回时，参照 [test_java_calls.py](../tests/test_java_calls.py) 覆盖受影响的调用形式。
预期 Java 异常时，可用 `self.assert_java_exception("java/lang/ClassCastException")` 核对异常类型并清除异常。
