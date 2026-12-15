# NetSentinel V0.1 关键技术决策

本文记录当前代码实际采用的技术选择、与早期规划不同的地方及其影响。早期
SRS、项目总纲和项目上下文保持原样，作为历史设计材料，不回写为“已经实现”。

无法从仓库历史确认的动机，本文明确标注为“当前仓库无法确认”，不补充推测。

## 决策汇总

| 编号 | 决策 | 当前实现 | 状态 |
|---|---|---|---|
| D01 | 输入范围 | 仅经典 PCAP、Ethernet、IPv4 | 已实现 |
| D02 | 读取方式 | 带文件指纹的流式逐包读取 | 已实现 |
| D03 | 时间模型 | 内部使用整数 `timestamp_us`，保留纳秒字段 | 已实现 |
| D04 | 长度口径 | `wire_len` 优先，缺失时回退 `captured_len` | 已实现 |
| D05 | 数据模型 | dataclass 标准化，不把 Scapy 对象传给核心模块 | 已实现 |
| D06 | 双向流键 | 端点规范化排序及 `transport`/`ip` scope | 已实现 |
| D07 | 流超时 | 活动流字典加带版本的最小堆 | 已实现 |
| D08 | IPv4 分片 | 非首分片使用 IP-only 聚合，不做重组 | 已实现 |
| D09 | 检测窗口 | 滑动窗口，而不是固定窗口 | 已实现 |
| D10 | R003 语义 | 统计不同目标 IPv4 主机数 | 已实现 |
| D11 | 告警证据 | 有界代表性证据，保留完整命中计数 | 已实现 |
| D12 | Web 图表 | 原生 SVG/JavaScript | 已实现 |
| D13 | 分析入口 | CLI 与 Web 共用 `AnalysisService` | 已实现 |
| D14 | 持久化 | SQLite、Repository、Schema V2 | 已实现 |
| D15 | 安全边界 | 本地单用户，非生产级部署 | 当前边界 |

## D01：只承诺经典 PCAP、Ethernet 和 IPv4

### 实际实现

[pcap_reader.py](../ingestion/pcap_reader.py) 接受经典 PCAP magic、版本 2.3/2.4
和 `LINKTYPE_ETHERNET=1`。PCAPNG、其他链路类型和 IPv6 不进入正常解析流程。

### 理由

V0.1 的重点是建立可验证的 PCAP→流→统计→检测闭环。提前支持大量容器格式和
链路封装会扩大测试矩阵，却不一定提高课程项目核心算法质量。

### 影响

- 输入失败能够明确分类。
- 解析和流键语义保持在可控范围。
- 后续扩展 PCAPNG、VLAN 或 IPv6 需要新增兼容性测试。

## D02：流式逐包读取并用文件指纹保证版本一致

### 实际实现

`inspect_pcap()` 在一遍扫描中计数并计算 SHA-256。读取阶段使用
`iter_pcap_packets()`，每次只保留当前记录。打开前路径状态、打开后 `fstat`、
读取后状态均参与校验。

`CaptureSource.fingerprint` 可供后续迭代验证同一文件版本。Windows 下
路径 `stat` 与描述符 `fstat` 的 ctime 语义不同，因此只在来源兼容或非 Windows
场景比较 ctime。

### 理由

64 MiB 文件虽然可以整体读取，但逐记录接口更接近后续流式处理，也能避免将所有
包载荷同时留在内存。

### 影响

- 文件增长、缩小、可检测修改和替换会失败。
- 同一内容、稳定文件会得到稳定 SHA-256。
- 极端并发写入若保持所有可检测元数据不变，仍不属于可完全排除的情况。

## D03：内部时间统一为 Unix 微秒

### 实际实现

[models.py](../core/models.py) 的 `PacketObservation` 使用
`timestamp_us: int`。纳秒 PCAP 同时保存 `timestamp_ns`，并用
`timestamp_precision` 标识原始精度。

### 理由

微秒整数便于稳定排序、时间窗口和 SQLite 存储，同时避免浮点时间比较误差。

### 影响

- 纳秒时间戳的毫秒/微秒统计使用向下取整到微秒。
- 原始纳秒值仍保留，未在输入阶段丢弃。
- 展示层统一转换为 UTC。

## D04：字节统计优先 wire_len

### 实际实现

`effective_bytes = wire_len if wire_len is not None else captured_len`。
Statistic 同时记录 fallback 包数、fallback 字节、已知 wire 字节和 captured 字节。

### 理由

截断捕获的 `captured_len` 会低估原始流量。V0.1 优先使用原始线路长度，并对无法
获得 wire_len 的情况明确标记。

### 影响

- `total_bytes = wire_bytes + wire_len_fallback_bytes`。
- `captured_bytes` 单独统计，不与有效流量字节混用。
- 被阈值截断的载荷仍可能拥有完整 `wire_len`，所以字节量不会假定捕获载荷完整。

## D05：核心模块与 Scapy 解耦

### 实际实现

Scapy 主要用于测试样本和 PCAP 生态兼容。正式输入由项目自己的 PCAP Reader
读取，协议字段转换为 dataclass `PacketObservation`。

### 理由

如果 FlowManager、Statistics 和 Alert 直接依赖 Scapy 对象，模型会被第三方库
细节绑定，测试也会更难构造确定性输入。

### 影响

- 核心模型可以脱离 Scapy 单元测试。
- Scapy 升级风险被限制在测试与样本工具附近。
- 当前 Parser 是项目自身的 IPv4/TCP/UDP/ICMP/DNS 元数据解析实现。

## D06：双向 FlowKey 使用规范化端点排序

### 实际实现

`FlowEndpoint.sort_key = (IPv4 整数, port 或 -1)`。较小端点作为 A，较大端点作为
B。`FlowKey` 包含 `run_id`、IPv4 版本、协议号、A/B 端点和 scope。

- TCP/UDP 且端口可靠：`transport`。
- ICMP、未知 IP 协议、非首分片或不可恢复端口的 TCP/UDP：`ip`。

### 理由

正反方向必须映射到同一个活动流，但方向计数仍要独立。包含 `run_id` 和 scope
可防止跨任务或不同可信度数据意外合并。

### 影响

- 反向报文进入同一 FlowRecord。
- A→B 与 B→A 分别累计。
- 完整五元组流和 IP-only 分片流不会错误合并。

## D07：活动流字典加版本化最小堆

### 实际实现

[flow_manager.py](../core/flow_manager.py) 使用：

```text
dict[FlowKey, FlowRecord]
heap[(deadline_us, sequence, flow_id, version, flow_key)]
```

每次更新流都增加版本并写入新 deadline。旧堆节点通过 flow_id、version 和当前
deadline 校验后惰性跳过。

### 理由

只扫描活动字典会在每个包上遍历所有流。堆能以较低成本处理多个超时事件。

### 影响

- TCP 默认空闲超时 120 秒。
- UDP 默认 30 秒。
- 其他协议默认 120 秒。
- 旧堆项不会错误关闭已更新的流。

## D08：IPv4 分片只保留信息，不重组

### 实际实现

- 首分片端口可靠时允许进入 transport 流。
- 非首分片不能伪造端口，使用 IP-only scope。
- 自身解析器不进行分片缓存或重组。

### 理由

端口扫描与传输协议统计需要可靠端口。把非首分片假装成完整 TCP/UDP 五元组会
产生错误关联。

### 影响

- 分片和 partial 计数保留。
- IP-only 流可以继续统计，不会静默丢弃。
- 不宣称还原原始传输层数据报。

## D09：检测由固定窗口规划改为滑动窗口实现

### 实际实现

[engine.py](../detection/engine.py) 将输入按 `(timestamp_us, packet_index)`
排序。每个检测组使用 `deque` 保存事件，并用 `Counter` 维护不同源、端口或主机
的数量。

窗口定义为：

```text
[current_time - window, current_time]
```

左边界保留，严格小于左边界的事件移除。

### 与早期设计的关系

早期项目总纲将固定窗口列为 V0.1 基线，后续检测任务明确要求滑动窗口，当前代码
以后者为准。当前仓库无法确认固定窗口改为滑动窗口的具体历史讨论时间，因此不
补充未经记录的理由。

### 影响

- 更符合连续异常频率检测。
- 时间窗口需要状态与去重。
- 测试覆盖左边界、过期清理、乱序和相同时间戳。

## D10：R003 当前是目标主机扫描规则

### 实际实现

当前 R003 按源 IPv4 分组，在 30 秒窗口内统计不同目标 IPv4 数量。TCP 和 UDP
均可参与，重复目标不会增加不同主机数量。

### 与早期设计的关系

部分早期材料可能将 ICMP 活动异常作为候选方向。当前实现以检测任务规定的“主机
扫描”语义为准。历史变更原因无法从当前仓库确认，不作推测。

### 影响

- R003 不使用 ICMP type/code 作为规则条件。
- 端口不是 R003 分组必要条件。
- 事件最终是“疑似主机扫描”，不是已确认攻击。

## D11：告警证据有界但不降低完整命中计数

### 实际实现

`DetectionEvidence` 保存：

- packet_index。
- Flow ID。
- 源/目的 IP。
- 目的端口。
- `matched_count`。
- `saved_packet_count`。
- `truncated`。

列表默认最多保存 100 个代表项。

### 理由

单条告警不应因大窗口无限增长 JSON。完整计数和代表性证据分层表达，既能调查，
也能控制存储。

### 影响

- 证据可能截断，但 `matched_count` 保持完整。
- 多个检测事件合并为告警时，首次时间保留、末次时间更新。

## D12：Web 图表使用原生 SVG/JavaScript

### 实际实现

[charts.js](../static/js/charts.js) 根据后端传入的 JSON 绘制 SVG 折线、面积、
网格和点。没有引入图表框架或 CDN。

### 与早期规划的关系

项目技术规划曾列出 ECharts。当前实际实现选择原生 SVG/JavaScript。

### 理由与影响

当前图表只需包数和字节数趋势，原生 SVG 足以支持离线、本地依赖最少的目标。
代价是复杂交互、图例和大规模数据能力有限。当前仓库无法确认框架选择改变的
具体历史会议或外部原因。

## D13：CLI 和 Web 共用 AnalysisService

### 实际实现

[services.py](../web/services.py) 的 `AnalysisService.analyze_path()` 负责：

```text
PCAP 验证
→ 解析
→ 聚合
→ 统计
→ 检测
→ 告警去重
→ SQLite 原子持久化
```

CLI 的 `analyze` 和 Flask 上传调用同一方法。

### 理由

两套入口分别实现业务流水线会产生状态、阈值和错误处理差异。

### 影响

- Run completed、Flow、Statistics、Alert 在同一事务保存。
- 捕获失败的 Run 标记为 failed。
- CLI/Web 行为一致性更容易测试。

## D14：SQLite Schema V1 与 V2

### 实际实现

V1 建立 `analysis_runs`、`flows`、`traffic_statistics`。

V2 增加 `alerts` 表及筛选索引。初始化使用 `BEGIN IMMEDIATE`，检查
`PRAGMA user_version`，重复初始化安全。

### 理由

告警是检测阶段新增实体。单独迁移避免重建 Run/Flow/Statistics 表，也不删除
历史数据。

### 影响

- Foreign Key 级联删除。
- Flow、Statistics、Alert 均依附于 Run。
- Statistics 和 Alert evidence 使用 JSON，保留完整结构但弱化字段级 SQL 查询。

## D15：本地单用户安全边界

### 实际实现

- 默认监听回环地址。
- 上传随机文件名、扩展名限制和大小限制。
- 会话 CSRF Token。
- 参数化 SQL。
- Secret Key 从环境变量读取，否则进程级随机生成。

### 影响与限制

以上措施适用于本地课程演示，不构成生产级认证、授权、多租户、审计、高可用或
抗公网攻击能力。文档和演示不得宣称生产安全能力。
