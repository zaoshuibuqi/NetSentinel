# NetSentinel 开发者学习指南

本文用于帮助开发者理解和维护当前代码，不表示开发者已经掌握全部内容。建议结合
源码、测试和实际运行逐步学习，并亲手完成每个主题的练习。

## 1. PCAP 文件结构和数据包读取

### 需要掌握的基础

- PCAP 全局头、记录头和 magic 字节序。
- 微秒/纳秒时间戳。
- `captured_len` 与 `wire_len`。
- 文件大小、记录数量、链路类型。
- 流式读取与文件句柄生命周期。

### 项目中的应用

[pcap_reader.py](../ingestion/pcap_reader.py) 使用标准库 `struct` 和
`hashlib` 实现经典 PCAP 读取，不把整个文件一次性加载。

核心函数：

- `_parse_header()`
- `_parse_record_header()`
- `inspect_pcap()`
- `iter_pcap_packets()`
- `calculate_sha256()`

读取时同时检查文件指纹，避免分析期间文件被替换或修改。

### 阅读练习

1. 在测试中找出大端微秒和小端纳秒样本。
2. 手算一条 PCAP 记录的 `seconds + microseconds/1e6`。
3. 说明为什么 PCAP 记录中的 `orig_len` 不能直接称为“捕获字节数”。

### 小实验

使用 `tools/pcap_samples.py` 生成一个文件，分别读取 `captured_len` 和
`wire_len`，观察 partial 样本的差异。

### 可能的面试问题

**问：为什么不能 `open(...).read()` 后交给 Scapy 处理全部包？**

参考答案：V0.1 文件虽然有限制，但逐记录读取更符合流式边界，也能避免把所有
包载荷同时保留在内存。项目还要求记录文件变化和读取预算。

### 继续学习

学习 pcap savefile 格式、端序、pcapng、链路层封装和安全的不可信文件解析。

## 2. Scapy 与 PacketObservation 的关系

### 需要掌握的基础

- 第三方协议库与内部模型分层。
- dataclass 字段和可空语义。
- 统一解析状态。

### 项目中的应用

Scapy 主要用于测试样本。正式分析路径由项目自己的 Parser 输出
`PacketObservation`，Flow、Statistics、Detection 不依赖 Scapy 对象。

阅读：

- [models.py](../core/models.py)
- [parser.py](../core/parser.py)
- [test_parser.py](../tests/test_parser.py)

### 阅读练习

选出 `PacketObservation` 中哪些字段可以合法为 `None`，解释例如 ICMP 端口为何
不能填 0。

### 小实验

构造一个捕获截断的 TCP 包，观察 `parse_status`、端口和 TCP flags 哪些保留。

### 可能的面试问题

**问：为什么不直接把 Scapy Packet 放进 FlowManager？**

参考答案：核心模型需要稳定、可序列化、可测试的字段契约。Scapy 对象会绑定库
版本和内部类结构，也不适合作为 SQLite/JSON 边界。

### 继续学习

学习 Scapy 的层绑定、`haslayer/getlayer`、异常解析和第三方库版本兼容。

## 3. 双向流键和方向判断

### 需要掌握的基础

- 五元组。
- 端点规范化顺序。
- 正向/反向事件。
- 可空端口和无端口协议。

### 项目中的应用

[flow.py](../core/flow.py) 用 `FlowEndpoint.sort_key` 排序端点，A/B 顺序稳定。
`FlowKey.from_endpoints()` 自动规范化，`direction_for()` 根据源端点判断方向。

### 阅读练习

给定：

```text
192.0.2.1:50000 -> 198.51.100.2:443
198.51.100.2:443 -> 192.0.2.1:50000
```

手动计算 A/B 端点并验证两个方向映射到相同 Key。

### 小实验

修改一个测试端口，确认 FlowKey 变化；再交换源/目的端点，确认 Key 不变。

### 可能的面试问题

**问：为什么流程方向不能由第一个包决定？**

参考答案：第一个包只说明首次观测方向，不能证明 TCP/UDP 发起端。TCP 发起端仅在
SYN 无 ACK 证据时推断，UDP 通常保持 unknown。

### 继续学习

学习规范化元组、NAT 前后差异、双向流、五元组复用和会话生命周期。

## 4. 哈希表与最小堆在 FlowManager 中的应用

### 需要掌握的基础

- dict 平均 O(1) 查找。
- 二叉最小堆和 `heapq`。
- 惰性删除/版本失效。

### 项目中的应用

[flow_manager.py](../core/flow_manager.py) 使用：

```text
dict[FlowKey, FlowRecord]
heap[(deadline, sequence, flow_id, version, key)]
```

每个更新流产生新 version。超时处理只有 flow_id、version 和 deadline 都匹配时
才关闭流，旧堆项会被跳过。

### 阅读练习

阅读 `_schedule_timeout()`、`_expire_flows()` 和
`test_stale_timeout_node_does_not_close_updated_flow()`。

### 小实验

构造 t=0 创建、t=100s 更新、t=200s 再次更新的 TCP 流，观察旧 120s deadline
不会提前关闭它。

### 可能的面试问题

**问：为什么不遍历全部活动流找最早超时？**

参考答案：逐包全表扫描成本会随活动流数量增长。最小堆把 deadline 排序维护交给
`heapq`，旧节点用版本校验惰性跳过。

### 继续学习

学习优先级队列、定时器轮、TTL 缓存和活跃流资源回收。

## 5. 流超时和状态生命周期

### 需要掌握的基础

- 事件时间与系统时间。
- 空闲超时。
- 输入结束和超时结束的区别。
- 流实例 ID。

### 项目中的应用

默认 TCP 120s、UDP 30s、其他 120s。`deadline = last_seen + timeout`。
达到或超过 deadline 时旧流结束，新包创建新 FlowRecord。

`finish()` 使用输入最后观测时间结束活动流，结束原因 `input_exhausted`。

### 阅读练习

阅读 `_idle_timeout()`、`_close_flow()`、`finish()` 和相关测试。

### 小实验

对相同 Key 分别输入 119/120 秒间隔，检查流实例数量和 flow_id。

### 可能的面试问题

**问：FIN/RST 为什么不直接关闭流？**

参考答案：当前没有完整 TCP 状态机，无法可靠区分关闭、重传、缺失数据和异常。
FIN/RST 只计数，V0.1 仍按空闲超时和输入结束切分。

### 继续学习

学习 TCP 状态机、重传、乱序、FIN/RST 语义和超时策略比较。

## 6. 流量统计与时间桶

### 需要掌握的基础

- 分母和口径。
- wire/captured 长度。
- 分层协议统计。
- 固定时间桶。
- Top N 稳定排序。

### 项目中的应用

[statistics.py](../core/statistics.py) 统计：

- 全局包数/字节。
- L3/L4/L7。
- DNS。
- Top IP。
- Top Flow。
- 非空时间桶。

时间桶：

```text
floor(timestamp_us / width) * width
```

### 阅读练习

阅读 `GlobalStatistics`、`L7Statistics`、`build_statistics()` 和
`test_wire_length_precedence_and_fallback_counts()`。

### 小实验

构造 wire_len 100、captured_len 80，再构造 wire_len None、captured_len 70，
手算 total、wire、fallback 和 captured。

### 可能的面试问题

**问：Top IP 的参与字节为什么可能大于总流量？**

参考答案：一个包同时参与源和目的两个端点的排行，Top IP 是端点参与口径，不是
全局流量分区。

### 继续学习

学习统计口径设计、时间序列、流式聚合和分位数/Top K 算法。

## 7. deque、Counter 和滑动窗口

### 需要掌握的基础

- deque 两端 O(1) 操作。
- Counter 增量与减量。
- 滑动窗口左右边界。
- 稳定排序。

### 项目中的应用

[engine.py](../detection/engine.py) 为每个检测组维护 deque 和 Counter。
R001 Counter 统计源 IP，R002 统计目的端口，R003 统计目标 IP。

窗口旧事件弹出时 Counter 同步递减，零计数键删除。

### 阅读练习

阅读 `_prune_syn_state()`、`_prune_port_state()` 和
`test_window_left_boundary_is_inclusive()`。

### 小实验

在 10s 窗口输入 t=0 和 t=10 的事件，再将第二个改为 t=11，比较触发差异。

### 可能的面试问题

**问：为什么重复端口不能简单用包数代替端口数？**

参考答案：规则关注不同目标端口数量。`Counter[port]` 的键数才是 unique count，
重复包只增加该端口频次。

### 继续学习

学习滑动窗口、HyperLogLog、Count-Min Sketch、事件时间与乱序处理。

## 8. 三项异常检测规则

### 需要掌握的基础

- 规则条件与阈值。
- 数据质量门槛。
- “规则命中不等于攻击”语义。

### 项目中的应用

- R001：10s，SYN≥100 且不同源≥5。
- R002：30s，不同目标端口≥20。
- R003：30s，不同目标 IP≥20。

配置位于 [rules.py](../detection/rules.py)。

### 阅读练习

阅读 `_detect_syn_flood()`、`_detect_port_scan()` 和
`_detect_host_scan()`。

### 小实验

逐个降低测试配置阈值，观察事件触发；再恢复默认阈值，观察 20 包的 R002/R003
样本和 120 包的 R001 样本。

### 可能的面试问题

**问：这些规则能证明发生攻击吗？**

参考答案：不能。规则只描述指定的频率和唯一数量异常。NAT、扫描工具、故障和
测试流量都可能触发，需要外部证据和校准。

### 继续学习

学习误报/漏报评估、NAT 影响、扫描检测、频率基线和异常评估指标。

## 9. 告警去重和证据关联

### 需要掌握的基础

- 告警和 DetectionEvent 的区别。
- 实体去重。
- 首次/末次时间。
- 证据有界和完整计数。

### 项目中的应用

[alerts.py](../core/alerts.py) 使用：

```text
(rule_id, source_ip, destination_ip, protocol)
```

合并事件时保留最早首次时间、更新末次时间、合并证据并限制长度。

### 阅读练习

阅读 `AlertManager.ingest_events()`、`Alert.merge_detection_event()` 和
`test_alert_evidence_is_bounded_and_keeps_full_count()`。

### 小实验

给同一去重键输入两次不同 packet_index 的 event，检查 Alert 数量和证据。

### 可能的面试问题

**问：证据列表被截断后，为什么`matched_count`仍有意义？**

参考答案：`matched_count`表示完整规则命中数量，证据列表只是可视化代表样本。
两者语义不同。

### 继续学习

学习告警关联、去重键、事件溯源、证据链和告警风暴控制。

## 10. SQLite 外键、索引和事务

### 需要掌握的基础

- 主键、外键。
- `ON DELETE CASCADE`。
- 索引查询路径。
- `BEGIN`、`COMMIT`、`ROLLBACK`。
- `PRAGMA user_version`。

### 项目中的应用

[database.py](../storage/database.py) 使用显式 `BEGIN IMMEDIATE`，连接启用
`PRAGMA foreign_keys = ON`，Schema 版本为2。

### 阅读练习

阅读 `SCHEMA_V1_SQL`、`SCHEMA_V2_SQL`、`Database.transaction()` 和
`test_failed_schema_migration_rolls_back()`。

### 小实验

删除一个 Run，检查 Flow、Statistics 和 Alert 是否全部消失。

### 可能的面试问题

**问：为什么 Run 表中的状态更新不能和统计保存分开提交？**

参考答案：分开提交可能出现 Run completed，但 Flow/Stats/Alert 缺失的部分成功
状态。原子事务保证对查询者可见的结果完整。

### 继续学习

学习 SQLite WAL、EXPLAIN QUERY PLAN、锁、事务隔离和迁移策略。

## 11. Repository 模式

### 需要掌握的基础

- 业务模型与 SQL 分离。
- 查询参数化。
- 事务边界。
- 数据读取对象。

### 项目中的应用

[repository.py](../storage/repository.py) 包含：

- RunRepository
- FlowRepository
- StatisticsRepository
- AlertRepository
- AnalysisRepository
- DashboardRepository

Flask 路由不直接拼接 SQL。

### 阅读练习

阅读 `FlowRepository.list_by_run()`、`AlertRepository.update_status()` 和
`AnalysisRepository.save_completed_analysis()`。

### 小实验

添加一个只读测试查询，要求使用 Repository 并检查 SQL 参数。

### 可能的面试问题

**问：Repository 是否就是 ORM？**

参考答案：不是。当前 Repository 是手写 SQL 和数据映射，没有对象关系映射框架。

### 继续学习

学习 Repository/Unit of Work 的边界、过度封装问题和 ORM 取舍。

## 12. AnalysisService

### 需要掌握的基础

- 应用服务层。
- 业务编排与算法实现分离。
- 错误生命周期。
- 原子持久化。

### 项目中的应用

[services.py](../web/services.py) 是 CLI/Web 共用入口，负责调用输入、解析、
聚合、检测、告警和仓库。

### 阅读练习

阅读 `AnalysisService.analyze_path()`，列出每个步骤抛错时 Run 的预期状态。

### 小实验

传入非法 PCAP 和合法 PCAP，比较 Run 状态、异常和数据库结果。

### 可能的面试问题

**问：为什么不让 Flask 路由直接调用各模块？**

参考答案：业务编排会重复，并且 CLI 与 Web 容易产生不一致。应用服务统一流程和
状态语义。

### 继续学习

学习应用服务、领域服务、事务脚本和依赖注入的差异。

## 13. Flask、Jinja2 与前端交互

### 需要掌握的基础

- Flask app factory。
- Blueprint 路由。
- Jinja 自动转义。
- CSRF。
- 表单与分页。
- 原生 JavaScript/SVG。

### 项目中的应用

[web/__init__.py](../web/__init__.py) 创建应用、数据库、AnalysisService、CSRF
和 Jinja filters。

[routes.py](../web/routes.py) 提供页面和查询。

templates 使用中文，static 使用本地 CSS/JS/SVG。

### 阅读练习

阅读 `create_app()`、`upload()`、`alert_status()` 和
`test_csrf_is_required()`。

### 小实验

无 CSRF 提交状态更新，观察400；再带 Token 提交，观察302和状态结果。

### 可能的面试问题

**问：为什么状态修改使用 POST？**

参考答案：GET 应安全、幂等、无副作用。状态修改需要显式 POST 和 CSRF。

### 继续学习

学习 WSGI、Flask 请求上下文、模板安全、CSRF、前后端 API 和并发任务模式。

## 14. 自动化测试和性能实验

### 需要掌握的基础

- unit/component/integration/end-to-end。
- pytest fixtures。
- 合成数据。
- 时间基准与内存基准。

### 项目中的应用

当前正式环境210项测试全部通过。可重复样本：

- [pcap_samples.py](../tools/pcap_samples.py)
- [test_system_acceptance.py](../tests/test_system_acceptance.py)

性能：

- [benchmark.py](../tools/benchmark.py)
- [performance_benchmark.md](performance_benchmark.md)

### 阅读练习

阅读系统场景参数化测试和 benchmark 的阶段、完整分析、tracemalloc 拆分。

### 小实验

运行 `python -m tools.benchmark`，比较三次运行波动，理解不可把独立阶段耗时
相加成100%。

### 可能的面试问题

**问：210项测试通过是否等于检测准确率100%？**

参考答案：不是。测试验证已知输入和软件行为，不代表真实攻击Precision/Recall，
也未计算FPR。

### 继续学习

学习 property-based testing、fuzzing、内存 RSS、profiling 和实验设计。

## 15. Git 版本管理

### 需要掌握的基础

- commit、branch、diff、status。
- 提交前审查。
- 敏感文件忽略。
- 不重写历史。

### 项目中的应用

Git 历史保存了输入解析、流、数据库、检测、Web和系统验收的阶段性提交。
T14只增加文档，不应自动提交或推送。

### 阅读练习

执行只读命令：

```powershell
git status
git log --oneline --decorate -10
git diff --check
git ls-files
```

检查 `.gitignore` 是否覆盖 `.venv`、PCAP、SQLite 和日志。

### 小实验

在一个独立分支创建文档练习，不使用 `reset --hard` 或历史重写；比较暂存与未暂存。

### 可能的面试问题

**问：为什么二进制测试数据和数据库不应直接提交？**

参考答案：可能包含隐私、体积增长、环境状态和不可复用数据。V0.1 通过生成器重建
合成样本。

### 继续学习

学习 Git对象模型、rebase、标签、发布流程、许可证和协作规范。
