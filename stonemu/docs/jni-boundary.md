# Java/JNI 声明式边界

StonEMU 不执行 DEX/ART 字节码，也不把 App 的 Java 方法硬编码进核心。JNI 基础表模型在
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

`--builtin-models` 配合 `--jni` 或 `jni-call` 启用额外 Java 方法，包含应用上下文、包信息、
字符串、集合和部分 JCA 行为。可选依赖用 `python -m pip install ".[jca]"` 安装。
内置模型不执行 DEX。非虚调用会检查声明类，字段访问会校验实例或静态属性、类型和接收者。

绑定 JNI 时，平台为 `android/content/res/AssetManager.mObject:J` 登记字段。
同一个 Java 对象的不同引用共享字段和关闭状态。绑定 APK 后，`Context.getAssets()` 获取管理器，
`AAssetManager_fromJava` 检查当前线程的 JNIEnv 和对象归属。字段 ID 和管理器令牌仅在模拟器会话内有效。
详见 [APK 和资源](android-platform.md#apk-和资源)。

## 5. 限制

- 对象生命周期是会话级句柄，不模拟 ART 局部/全局引用计数或 GC。
- 类层次只使用 `class_hierarchy` 显式声明的关系和上述内建规则。方法查找不做继承/重载解析，未注册方法直接停止。
  `GetPrimitiveArrayCritical` 返回的是带 `isCopy=1` 的副本，不是 ART 锁定的原始数组内存。
- Java model 的动作是显式边界值；修改模型会改变 native 分支结果，因此报告中始终保留
  model 的 SHA256、来源和 `environment_complete=false`。
- 没有 ART/DEX、真实传感器/网络/ContentProvider 或并发线程调度。
