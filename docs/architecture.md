# NetSentinel V0.1 系统架构

## 1. 系统定位

NetSentinel V0.1 是一个本地、离线、单用户的 PCAP 流量分析与异常行为检测工具。
系统读取授权捕获文件，标准化协议元数据，聚合双向网络流，计算流量统计，执行
R001–R003 实验性检测规则，并通过 CLI 或 Flask Web 查询结果。

系统不执行主动探测、攻击、阻断或解密，不将规则命中描述为已确认攻击。

## 2. 技术栈

| 技术 | 当前用途 |
|---|---|
| Python 3.14.0 | 核心运行环境 |
| Scapy 2.8.0 | 合成测试样本、PCAP 生态兼容 |
| Flask 3.1.3 | 本地 Web 应用 |
| SQLite | Run、Flow、Statistics、Alert 持久化 |
| pytest 9.2.0 | 自动化测试 |
| HTML/CSS/原生 JavaScript/SVG | 中文 Dashboard 和交互 |

## 3. 模块划分

```mermaid
flowchart LR
    UI[Flask UI<br/>web/routes.py<br/>templates/static]
    CLI[CLI<br/>cli/commands.py]
    SVC[AnalysisService<br/>web/services.py]
    PCAP[PCAP Reader<br/>ingestion/pcap_reader.py]
    PARSER[Parser<br/>core/parser.py]
    MODEL[PacketObservation<br/>core/models.py]
    FLOW[FlowKey / FlowRecord<br/>core/flow.py]
    FM[FlowManager<br/>core/flow_manager.py]
    AGG[Aggregation<br/>core/aggregation.py]
    STATS[TrafficStatistics<br/>core/statistics.py]
    DET[DetectionEngine<br/>detection/engine.py]
    ALERT[AlertManager / Alert<br/>core/alerts.py]
    REPO[Repositories<br/>storage/repository.py]
    DB[(SQLite<br/>Schema V2)]

    UI --> SVC
    CLI --> SVC
    UI --> REPO
    CLI --> REPO
    SVC --> PCAP
    PCAP --> PARSER
    PARSER --> MODEL
    MODEL --> AGG
    AGG --> FM
    FM --> FLOW
    AGG --> STATS
    SVC --> DET
    DET --> ALERT
    SVC --> REPO
    REPO --> DB
```

Web 查询页面直接通过 Repository 读取已有结果；分析写操作经
`AnalysisService`。CLI 同样复用该服务，避免出现第二套分析流水线。

## 4. 完整数据处理流程

```mermaid
flowchart TD
    A[本地经典 PCAP] --> B{inspect_pcap<br/>路径、大小、格式、链路、SHA}
    B -->|失败| E[AnalysisServiceError<br/>Run 不存在或标记 failed]
    B -->|成功| C[创建 running Run]
    C --> D[iter_pcap_packets<br/>逐记录读取]
    D --> F[parse_capture<br/>Ethernet / IPv4 / TCP / UDP / ICMP / DNS]
    F --> G[PacketObservation 列表]
    G --> H[aggregate_traffic]
    H --> I[稳定排序]
    I --> J[FlowManager<br/>双向流和空闲超时]
    J --> K[FlowRecord]
    K --> L[TrafficStatistics]
    L --> M[DetectionEngine R001–R003]
    M --> N[AlertManager 去重]
    N --> O[Save Run completed + Flow + Statistics + Alerts<br/>单事务]
    O --> P[(SQLite)]
    P --> Q[CLI JSON 查询]
    P --> R[Flask 中文页面]
```

重要实现位置：

- `inspect_pcap()`：[pcap_reader.py](../ingestion/pcap_reader.py)
- `iter_pcap_packets()`：[pcap_reader.py](../ingestion/pcap_reader.py)
- `parse_packet()`：[parser.py](../core/parser.py)
- `PacketObservation`：[models.py](../core/models.py)
- `aggregate_traffic()`：[aggregation.py](../core/aggregation.py)
- `FlowManager`：[flow_manager.py](../core/flow_manager.py)
- `build_statistics()`：[statistics.py](../core/statistics.py)
- `DetectionEngine.detect()`：[engine.py](../detection/engine.py)
- `AlertManager.ingest_events()`：[alerts.py](../core/alerts.py)

## 5. AnalysisService 职责

[AnalysisService](../web/services.py) 是 CLI 与 Web 共用的应用服务。

主要职责：

1. 生成或接收 `run_id`。
2. 校验 PCAP 并获取 SHA-256、文件大小和文件指纹。
3. 创建 running Analysis Run。
4. 使用相同文件指纹迭代包。
5. 调用 Parser、Aggregation、Statistics、Detection 和 AlertManager。
6. 通过 `AnalysisRepository.save_completed_analysis()` 原子保存全部结果。
7. 捕获分析异常并将已创建的 Run 标记 failed。
8. 返回 `AnalysisOutcome`。

服务不包含统计或检测算法本身，只负责编排。

## 6. CLI 与 Web 复用关系

```mermaid
flowchart LR
    CLI[python -m cli.commands analyze] --> SVC[AnalysisService]
    WEB[POST /upload] --> SVC
    SVC --> PIPE[统一离线分析流水线]
    PIPE --> DB[(SQLite)]
    CLI --> QUERY[CLI Query Repositories]
    WEB --> QUERY2[Flask Query Repositories]
    QUERY --> DB
    QUERY2 --> DB
```

CLI 和 Web 的查询均复用：

- `RunRepository`
- `FlowRepository`
- `StatisticsRepository`
- `AlertRepository`
- `DashboardRepository`

## 7. 任务生命周期

```mermaid
stateDiagram-v2
    [*] --> Missing
    Missing --> Running: PCAP 校验成功并创建 Run
    Running --> Completed: 分析、检测和原子持久化成功
    Running --> Failed: 捕获、解析、检测或保存异常
    Running --> Running: 进程被强制终止，可形成残留 running
    Completed --> [*]
    Failed --> [*]
```

说明：

- 典型业务异常由 Service 捕获并标记 `failed`。
- 强制终止进程可能留下 `running`，不会被误报为 `completed`。
- completed 更新、Flow、Statistics 和 Alerts 在同一 SQLite 事务中完成。

## 8. 错误处理

PCAP Reader 区分：

- 文件不存在/非普通文件。
- 空文件、过大、损坏。
- 不支持的格式、版本和链路类型。
- 数据包数量超限。
- 读取过程中文件变化。

Parser 使用统一解析状态：

- `success`
- `partial`
- `unsupported`
- `malformed`

FlowManager 区分：

- malformed、无可靠键、partial/unsupported 未归属。
- 活动/完成流容量错误。
- run 隔离和时间顺序错误。

Web 层将常见业务错误映射为中文提示；内部异常类型与原始数据库错误不直接作为
稳定 API 合同。

## 9. 并发与部署边界

V0.1 按单任务、本地单用户设计。当前没有：

- 后台任务队列。
- 多进程分析调度。
- 多租户和用户认证。
- 生产 WSGI 部署配置。

Flask 上传分析在请求线程内同步完成。
