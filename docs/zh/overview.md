# 概述 (Overview)

Ghidra Bridge 为正在运行的 Ghidra 程序提供网络访问。
该桥接支持两种网络传输协议：WebSocket JSON-RPC 2.0 与 MCP Streamable HTTP `2026-07-28`。
注册表定义 57 个公共点分方法，从 `interface.get` 到 `batch.execute`。
WebSocket 发布全部 57 个方法。
MCP 发布 56 个方法，且不发布 `interface.get`。
运行时 JAR 包不包含任何第三方依赖。

## 设计目标

- **统一目录**：所有操作、Schema 和处理器均集中在单一类型化方法注册表中。
- **协议对等**：WebSocket 与 MCP 共享相同的参数定义、返回值结构、错误信息及验证规则。
- **零外部依赖**：核心运行时与传输层仅使用标准 Java 21 平台库实现。
- **严格隔离**：Ghidra 专有 API 严格限定在适配器模块的领域服务接口后。

## 并发与会话模型

桥接服务在每个会话中绑定到一个活跃的 Ghidra 程序。
请求校验、字段投影检查与响应编码均在分发锁之外执行。
分发器使用公平读写锁协调程序访问：
- 只读操作与只读 `batch.execute` 请求共享读锁，并在有界反编译进程池支持下跨活跃 HTTP 会话并发执行。
- 程序修改操作、包含修改的 `batch.execute` 请求以及 `session.shutdown` 按公平顺序获取独占写锁，确保写入不会饥饿且读取始终看到已提交的程序状态。

Ghidra 的后台自动分析在独立线程中运行。
在后台分析运行期间：
- 读取操作保持可用。
- 修改操作将返回 HTTP 状态码 `409` 及错误码 `analysis_in_progress`。
- 新分析请求将返回状态码 `409` 及错误码 `analysis_already_running`。

## 通用请求模式

在两种传输协议中，各类方法均遵循标准的资源交互模式：

- **获取与删除 (Get/Delete)**：请求提供 `selector` 选择器对象，例如地址或标识符。
- **更新 (Update)**：请求提供 `selector` 对象及包含修改字段的 `patch` 补丁对象。
- **创建 (Create)**：请求提供包含初始属性的 `resource` 资源对象。
- **列表 (List)**：请求接受可选的 `filter` 过滤对象，以及包含 `limit` 数量上限与不透明 `cursor` 游标字符串的可选 `page` 对象。
- **字段投影 (Projection)**：列表与获取操作支持可选的 `projection.fields` 字段数组，以过滤返回属性。

## 有界地址扫描

按地址排序的扫描操作以协作方式检查内存项。
适用的列表查询操作包括：
- `code_unit.list`
- `data_unit.list`
- `instruction.list`
- `function.list`
- `global_variable.list`
- `symbol.list`
- `comment.list`
- `flow_override.list`
- `reference.list`

扫描操作接受 `scan` 对象。
`scan.range` 对象指定 `start` 和 `end` 地址。
`scan.timeout_ms` 超时限制在 100 至 60000 毫秒之间。
默认超时时间为 1000 毫秒。

响应结果中包含 `scan` 扫描元数据块：

```json
{
  "items": [],
  "next_cursor": "eyJ...",
  "scan": {
    "kind": "address",
    "requested_start": "ram:00100000",
    "requested_end": "ram:001fffff",
    "scanned_start": "ram:00100000",
    "scanned_end": "ram:0017ffff",
    "complete": false,
    "stop_reason": "timeout",
    "elapsed_ms": 1000
  }
}
```

`stop_reason` 属性报告 `completed`（完成）、`limit`（达上限）或 `timeout`（超时）。
即使匹配结果为 0，未完成的扫描仍会返回 `next_cursor`。
调用方将该值作为 `page.cursor` 传递，即可从上次扫描终止的位置继续扫描。

## 函数修改

如果新函数体与已有函数重叠，`function.create` 会失败。
该操作创建普通函数，不会自动识别 thunk。
`function.delete` 删除函数定义，但保留指令和数据。

## C++ 名称

当名称是经过修饰（mangled）的 C++ 名称时，函数、符号与调用结果会包含 `demangled_name`。
桥接只读取该值，不修改程序。

符号的 `namespace` 属性包含完整命名空间路径，例如 `std::vector`。
`symbol.list` 的 namespace 过滤器也按同样的完整路径比较。
`symbol.demangle` 在一个事务中为所有经过修饰的主符号应用 C++ 名称。
它不修改函数签名或数据类型。
修饰后的原名称会保留为次要标签。

## 反编译文档

format 为 `document` 的 `decompilation.get` 会从一次反编译返回 C 文本及其 `lines`。
每行包含从 0 开始的 `number`、`indent` 以及其 token。
token 的 `start` 与 `end` 是从 0 开始、包含缩进的 UTF-16 列。

token 的 `address` 是 token 本身的地址。
token 的 `location_address` 是 Ghidra GUI 为该 token 选择的地址。
`code_unit_address` 是 `location_address` 处代码单元的起始地址。
设置 `include_comments` 会显示所有原生注释类型，并返回可重复注释。
如果 `comments_complete` 为 false，注释列表不完整，请查看警告。

## 全局变量与数据协调

`global_variable` 系列方法统一协调顶层定义数据与其主标签。
要创建或更新全局变量，请提供地址、名称与数据类型引用。
变更操作绝不会覆盖指令或无关的已定义数据。
客户端删除全局变量时，桥接会清除其数据定义。
除非客户端请求删除标签，否则桥接会保留标签。

## C 声明与函数原型

数据类型写入字段既接受结构化 `data_type_reference` 对象，也接受 C 类型字符串，例如 `const uint8_t *` 或 `int (*)(void *)`。
读取结果始终返回规范的结构化 `data_type_reference` 对象。

`data_type.parse_c` 在一个事务中解析 C 声明（`struct`、`union`、`enum` 和 `typedef`），并将创建的类型保存到目标分类。
`function.patch` 接受可选的 `patch.signature` 字符串，以单步应用 C 函数原型。
该原型会同时设置返回类型、函数名、调用约定、可变参数标志和参数列表。
`function.patch` 还接受 `patch.parameters`，可在单个事务中原子替换完整参数列表。
`patch.signature` 与 `patch.parameters` 均会保留兼容的自定义变量存储位置。

C 类型字符串最大为 4,096 UTF-8 字节。
`patch.signature` 最大为 8,192 UTF-8 字节，`declarations` 最大为 65,536 UTF-8 字节。

## 后续阅读

- 查阅[体系架构指南](architecture.md)了解模块划分。
- 阅读[协议规范](protocol.md)掌握信封格式与错误定义。
- 查阅[批处理与事务](batch-and-transactions.md)了解原子执行机制。
- 查阅[方法参考](../api.md)获取 57 个方法的完整列表。
