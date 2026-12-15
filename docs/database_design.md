# NetSentinel V0.1 数据库设计

## 1. 设计目标

SQLite 用于保存离线分析任务、双向流摘要、完整 TrafficStatistics JSON 和结构化
告警。所有连接启用外键；分析结果使用独立事务保存。

默认数据库：

```text
data/netsentinel.db
```

数据库定义位于 [database.py](../storage/database.py)，Repository 位于
[repository.py](../storage/repository.py)。

## 2. ER 图

```mermaid
erDiagram
    ANALYSIS_RUNS ||--o{ FLOWS : contains
    ANALYSIS_RUNS ||--o| TRAFFIC_STATISTICS : has
    ANALYSIS_RUNS ||--o{ ALERTS : produces

    ANALYSIS_RUNS {
        TEXT run_id PK
        TEXT source_filename
        TEXT source_sha256
        INTEGER file_size
        TEXT started_at
        TEXT completed_at
        TEXT status
        INTEGER total_packets
        INTEGER total_bytes
        INTEGER total_flows
        TEXT error_message
    }

    FLOWS {
        TEXT flow_id PK
        TEXT run_id FK
        TEXT protocol
        TEXT endpoint_a
        TEXT endpoint_b
        TEXT endpoint_a_ip
        INTEGER endpoint_a_port
        TEXT endpoint_b_ip
        INTEGER endpoint_b_port
        INTEGER packet_count
        INTEGER byte_count
        INTEGER a_to_b_packets
        INTEGER b_to_a_packets
        INTEGER a_to_b_bytes
        INTEGER b_to_a_bytes
        INTEGER first_seen_us
        INTEGER last_seen_us
        INTEGER duration_us
        TEXT initiator_endpoint
        TEXT initiator_basis
        TEXT end_reason
    }

    TRAFFIC_STATISTICS {
        TEXT run_id PK
        TEXT statistics_json
        TEXT created_at
    }

    ALERTS {
        TEXT alert_id PK
        TEXT run_id FK
        TEXT rule_id
        TEXT rule_name
        TEXT severity
        TEXT status
        TEXT source_ip
        TEXT destination_ip
        TEXT protocol
        INTEGER first_seen_us
        INTEGER last_seen_us
        TEXT created_at
        TEXT updated_at
        TEXT title
        TEXT description
        INTEGER observed_count
        INTEGER threshold
        TEXT evidence_json
    }
```

## 3. 表结构

### 3.1 analysis_runs

| 字段 | 类型 | 约束 | 含义 |
|---|---|---|---|
| `run_id` | TEXT | PK | 分析任务唯一 ID |
| `source_filename` | TEXT | NOT NULL | 用户可见源文件名 |
| `source_sha256` | TEXT | NOT NULL | PCAP SHA-256 |
| `file_size` | INTEGER | NOT NULL, >=0 | 文件字节数 |
| `started_at` | TEXT | NOT NULL | UTC ISO 时间 |
| `completed_at` | TEXT | NULL | UTC ISO 完成时间 |
| `status` | TEXT | running/completed/failed | 任务状态 |
| `total_packets` | INTEGER | NOT NULL, >=0 | 总包数 |
| `total_bytes` | INTEGER | NOT NULL, >=0 | 有效流量字节 |
| `total_flows` | INTEGER | NOT NULL, >=0 | 完成流数 |
| `error_message` | TEXT | NULL | 失败原因 |

### 3.2 flows

| 字段 | 类型 | 约束 | 含义 |
|---|---|---|---|
| `flow_id` | TEXT | PK | 流实例 ID |
| `run_id` | TEXT | FK, NOT NULL | 所属任务 |
| `protocol` | TEXT | NOT NULL | tcp/udp/icmp/ip:N |
| `endpoint_a` | TEXT | NOT NULL | 规范化端点文本 |
| `endpoint_b` | TEXT | NOT NULL | 规范化端点文本 |
| `endpoint_a_ip` | TEXT | NOT NULL | A IP，索引字段 |
| `endpoint_a_port` | INTEGER | NULL | A 端口 |
| `endpoint_b_ip` | TEXT | NOT NULL | B IP，索引字段 |
| `endpoint_b_port` | INTEGER | NULL | B 端口 |
| `packet_count` | INTEGER | >=0 | 总包数 |
| `byte_count` | INTEGER | >=0 | 总有效字节 |
| `a_to_b_packets` | INTEGER | >=0 | A→B 包数 |
| `b_to_a_packets` | INTEGER | >=0 | B→A 包数 |
| `a_to_b_bytes` | INTEGER | >=0 | A→B 字节 |
| `b_to_a_bytes` | INTEGER | >=0 | B→A 字节 |
| `first_seen_us` | INTEGER | NOT NULL | 首次捕获时间 |
| `last_seen_us` | INTEGER | NOT NULL | 末次捕获时间 |
| `duration_us` | INTEGER | >=0 | 观测持续时间 |
| `initiator_endpoint` | TEXT | NULL | 可靠发起端点 |
| `initiator_basis` | TEXT | NOT NULL | 发起端依据 |
| `end_reason` | TEXT | NULL | 空闲超时/输入结束 |

### 3.3 traffic_statistics

| 字段 | 类型 | 约束 | 含义 |
|---|---|---|---|
| `run_id` | TEXT | PK/FK | 每个 Run 一份完整统计 |
| `statistics_json` | TEXT | NOT NULL | `TrafficStatistics.to_dict()` |
| `created_at` | TEXT | NOT NULL | 保存时间 |

### 3.4 alerts

| 字段 | 类型 | 约束 | 含义 |
|---|---|---|---|
| `alert_id` | TEXT | PK | 告警唯一 ID |
| `run_id` | TEXT | FK, NOT NULL | 所属任务 |
| `rule_id` | TEXT | NOT NULL | R001/R002/R003 |
| `rule_name` | TEXT | NOT NULL | 规则显示名 |
| `severity` | TEXT | NOT NULL | low/medium/high/critical |
| `status` | TEXT | CHECK | open/acknowledged/resolved |
| `source_ip` | TEXT | NULL | 源实体 |
| `destination_ip` | TEXT | NULL | 目的实体 |
| `protocol` | TEXT | NULL | TCP/UDP/混合 |
| `first_seen_us` | INTEGER | NOT NULL | 首次检测时间 |
| `last_seen_us` | INTEGER | NOT NULL | 最近检测时间 |
| `created_at` | TEXT | NOT NULL | 告警创建时间 |
| `updated_at` | TEXT | NOT NULL | 最近更新时间 |
| `title` | TEXT | NOT NULL | 标题 |
| `description` | TEXT | NOT NULL | 检测说明 |
| `observed_count` | INTEGER | >=0 | 实际观测值 |
| `threshold` | INTEGER | >=0 | 触发阈值 |
| `evidence_json` | TEXT | NOT NULL | 结构化证据 |

## 4. 外键和索引

三个子表均声明：

```sql
FOREIGN KEY (run_id)
REFERENCES analysis_runs(run_id)
ON DELETE CASCADE
```

索引：

- `analysis_runs(started_at)`
- `flows(run_id)`
- `flows(protocol)`
- `flows(endpoint_a_ip)`
- `flows(endpoint_b_ip)`
- `flows(first_seen_us)`
- `alerts(run_id)`
- `alerts(rule_id)`
- `alerts(severity)`
- `alerts(status)`
- `alerts(source_ip)`
- `alerts(first_seen_us)`

每个 `Database.connect()` 执行：

```sql
PRAGMA foreign_keys = ON;
```

## 5. Schema 版本和迁移

当前：

```text
SCHEMA_VERSION = 2
PRAGMA user_version = 2
```

### V1

- `analysis_runs`
- `flows`
- `traffic_statistics`
- 基础 Run/Flow 索引

### V1 → V2

V2 只新增 `alerts` 表和 Alert 索引，不重建或删除 V1 表。

初始化流程：

```text
读取 PRAGMA user_version
→ 若版本高于支持值则拒绝
→ BEGIN IMMEDIATE
→ CREATE TABLE/INDEX IF NOT EXISTS
→ 写入 user_version=2
→ COMMIT
```

失败时 rollback。测试覆盖 V1 历史数据保留和迁移失败回滚。

## 6. 原子分析事务

[AnalysisRepository](../storage/repository.py) 的
`save_completed_analysis()` 在一个事务内：

1. 检查 Run 存在且尚未 completed。
2. 更新 Run 的完成时间、总包数、总字节、总流数和 completed 状态。
3. 替换该 Run 的 Flow 集合。
4. Upsert Statistics JSON。
5. 替换 Alert 集合。

任一步失败都会整体回滚。不会出现 Run 已 completed 但统计或告警缺失的已提交
状态。

Run 删除使用外键级联；Repository 不手工逐表删除。

## 7. JSON 字段设计

### statistics_json

保存完整 `TrafficStatistics.to_dict()`：

- 全局统计。
- L3/L4/L7。
- TimeBucket。
- Top IP。
- Top Flow。
- FlowSummary。
- 统计口径参数。

优点：

- 保持完整结构。
- Schema 演进成本低。
- 适合当前 Web 整体读取。

局限：

- 难以直接按嵌套统计字段建立 SQL 索引。
- 大文档更新和字段级查询不如规范化表。
- 当前 V0.1 以 Run 为单位保存，不做增量统计更新。

### evidence_json

保存 Alert 的证据：

- packet_indices。
- flow_ids。
- source_ips。
- destination_ips。
- destination_ports。
- matched_count。
- saved_packet_count。
- truncated。

证据列表有上限，完整命中计数单独保存。

## 8. 数据访问约束

- 所有用户输入值均使用参数绑定。
- 动态 SQL 只拼接内部固定列名或 WHERE 片段。
- 分页使用 `LIMIT ? OFFSET ?`。
- Flow 时间过滤采用区间重叠：

```text
last_seen_us >= start
AND first_seen_us <= end
```

- 时间字段 `*_us` 均为 Unix 微秒。
- `*_at` 均为 UTC ISO 文本。
