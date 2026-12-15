# NetSentinel V0.1 核心算法说明

本文以当前代码为准，说明 PacketObservation、双向流、统计、滑动窗口检测、告警
去重和证据关联。所有规则均为实验性异常行为检测，命中不代表已经证实攻击。

## 1. PacketObservation 标准化

实现位置：

- [models.py](../core/models.py)
- [parser.py](../core/parser.py)

每个 PCAP 记录转换为一个 `PacketObservation`，保存：

- 原始包序号与捕获时间。
- 微秒和可选纳秒时间。
- captured_len、wire_len。
- MAC、EtherType。
- IPv4 地址、协议号、总长度和分片信息。
- TCP/UDP 端口、TCP 9 位原始标志。
- ICMP type/code。
- DNS ID、响应标志、查询名和 QTYPE。
- parse_status 与 error code。

解析状态：

| 状态 | 含义 |
|---|---|
| `success` | 支持范围内字段完整解析 |
| `partial` | 已解析部分字段，后续字段缺失或分片/截断 |
| `unsupported` | 协议或封装不在支持范围 |
| `malformed` | 结构关系或长度不合法 |

字段不适用或不可靠时使用 `None`，不使用虚假端口 0。

## 2. 双向 FlowKey

实现位置：[flow.py](../core/flow.py)

### 端点排序

```text
endpoint_key = (IPv4 整数地址, port if port is not None else -1)
```

较小端点记为 A，较大端点记为 B。

`FlowKey`：

```text
(run_id, ip_version, protocol_number,
 endpoint_a, endpoint_b, key_scope)
```

`key_scope`：

- `transport`：两个 TCP/UDP 端口均可靠。
- `ip`：ICMP、未知 IP 协议、IP-only 或非首分片。

伪代码：

```text
if source == destination:
    reject key
a, b = sorted(source, destination, key=endpoint_sort_key)
return FlowKey(run_id, ip_version, protocol_number, a, b, scope)
```

方向：

```text
source == endpoint_a -> a_to_b
source == endpoint_b -> b_to_a
```

方向由端点决定，不依赖报文到达顺序。

## 3. FlowRecord 和方向统计

`FlowRecord` 保存：

- `a_to_b_packets`、`a_to_b_bytes`
- `b_to_a_packets`、`b_to_a_bytes`
- 首次/末次时间和包序号。
- 初始方向。
- 发起端与依据。
- partial、unsupported、fragment、TCP、DNS 计数。

派生值：

```text
packet_count = a_to_b_packets + b_to_a_packets
byte_count = a_to_b_bytes + b_to_a_bytes
duration_us = last_seen_us - first_seen_us
is_bidirectional = both directions > 0
```

TCP 发起端仅在 SYN=1 且 ACK=0 时推断。SYN+ACK 不构成发起端证据。冲突方向的
SYN 证据会把发起端改为 unknown。FIN/RST 只计数，不宣称完整 TCP 状态机。

## 4. FlowManager

实现位置：[flow_manager.py](../core/flow_manager.py)

### 数据结构

```text
active_flows: dict[FlowKey, FlowRecord]
timeout_heap: heap[(deadline_us, sequence,
                    flow_id, version, flow_key)]
versions: dict[FlowKey, int]
```

默认超时：

| 协议 | 空闲超时 |
|---|---:|
| TCP | 120 秒 |
| UDP | 30 秒 |
| 其他 | 120 秒 |

deadline：

```text
deadline_us = last_seen_us + idle_timeout_us
```

处理新包前，关闭所有 `deadline_us <= current_timestamp_us` 的有效堆事件。

### 旧堆节点

流更新后版本加 1 并插入新事件。旧节点被跳过，除非：

1. FlowKey 仍有活动流。
2. flow_id 匹配。
3. version 匹配。
4. 当前 deadline 与堆事件匹配。

### 流创建伪代码

```text
expire_flows(packet.timestamp_us)
key = build_reliable_key(packet)
if key is None:
    record_unassigned(packet)
elif key not active:
    check active capacity
    record = FlowRecord.start(...)
    active[key] = record
    schedule_timeout(version=1)
else:
    record.update_observation(...)
    version += 1
    schedule_timeout(new_version)
```

### Flow 键和质量策略

- TCP/UDP、状态 success/partial、端口可靠：transport。
- 非首分片：IP-only，避免伪造端口。
- 首分片端口可靠：可进入 transport。
- unknown IP 协议：协议号加 IP，IP-only。
- malformed：不进入正常流。
- partial：只有能形成可靠键时才进入流。

## 5. 字节和未归属统计

有效字节：

```text
effective_bytes =
    wire_len if wire_len is not None
    else captured_len
```

FlowRecord 同时累计 fallback 包数和字节。

未归属包括：

- malformed。
- 缺少 IP、协议或必要端口。
- 两端点相同。
- run 不匹配。

容量使用明确异常，不静默淘汰。

## 6. TrafficStatistics

实现位置：[statistics.py](../core/statistics.py)

### 全局口径

| 指标 | 口径 |
|---|---|
| total_packets | 所有唯一 PacketObservation |
| total_bytes | 所有包有效字节 |
| captured_bytes | 所有 captured_len |
| wire_bytes | 已知 wire_len 之和 |
| fallback | wire_len 缺失时用 captured_len |
| ipv4_hosts | 观测到的 IPv4 端点去重 |
| total_flows | 完成 FlowRecord |
| unassigned | FlowManager 未归属包 |

分层：

- L3：IPv4、其他已识别、未知。
- L4：TCP、UDP、ICMP、其他 IP 协议、未知。
- L7：DNS、其他、未知。

DNS 不替代 L4 UDP；各层分母独立。

### 时间桶

默认 60 秒：

```text
bucket_start_us =
    floor(timestamp_us / bucket_width_us) * bucket_width_us
```

只输出非空桶。

### Top IP

按端点参与流量：

```text
participated_bytes(ip) += packet_effective_bytes
```

源和目的 IP 都计入参与流量，因此 Top IP 的字节总和可能大于全局总字节。

### Top Flow

排序：

```text
byte_count desc,
packet_count desc,
first_seen_us asc,
flow_id asc
```

## 7. 滑动窗口检测

实现位置：[engine.py](../detection/engine.py)

输入先按：

```text
(timestamp_us, packet_index)
```

稳定排序。

窗口：

```text
[current_time - window_us, current_time]
```

左边界事件保留；严格小于左边界的旧事件移除。

每个规则、每个分组维护：

- `deque`：窗口内事实。
- `Counter`：不同源、端口或目标数量。

## 8. R001：疑似 TCP SYN 洪泛

默认：

```text
window_us = 10_000_000
syn_threshold = 100
unique_source_threshold = 5
severity = high
```

条件：

- `protocol_number == 6`
- SYN=1
- ACK=0
- 按目标 IPv4 分组

触发：

```text
window_syn_count >= 100
AND
window_unique_source_count >= 5
```

SYN+ACK 不计入初始 SYN。事件记录目标 IP、SYN 数、不同源、时间范围和证据。

## 9. R002：疑似端口扫描

默认：

```text
window_us = 30_000_000
unique_port_threshold = 20
severity = medium
```

条件：

- TCP 或 UDP。
- 源 IP、目标 IP 和目标端口可靠。
- 按 `(source_ip, destination_ip, protocol_number)` 分组。
- 非首分片跳过。

触发：

```text
unique destination port count >= 20
```

同一目标端口重复报文不增加不同端口数。

## 10. R003：疑似主机扫描

默认：

```text
window_us = 30_000_000
unique_host_threshold = 20
severity = medium
```

条件：

- TCP 或 UDP。
- 源、目的 IPv4 可靠。
- 按源 IP 分组。
- 统计不同目标 IPv4。

触发：

```text
unique destination IPv4 count >= 20
```

重复目标不增加不同主机数。

## 11. 告警去重

实现位置：[alerts.py](../core/alerts.py)

去重键：

```text
(rule_id, source_ip, destination_ip, protocol)
```

相同实体事件合并：

- 首次时间取较早值。
- 最近时间取较晚值。
- 观测数量取较大值。
- 证据列表去重并受限。
- 不重置已有状态。

状态：

```text
open -> acknowledged / resolved
acknowledged -> resolved
resolved -> terminal
```

`AlertManager` 是分析过程中的内存去重；SQLite 保存最终告警。

## 12. 证据关联和截断

证据列表默认上限 100。保留：

- packet_index。
- Flow ID。
- 源/目的 IP。
- 目的端口。
- matched_count。
- saved_packet_count。
- truncated。

`matched_count` 是完整命中数量，不因列表截断而减少。

Flow ID 关联使用：

- 协议。
- 规范化端点。
- packet timestamp 是否位于已完成 FlowRecord 时间区间。

只有恰好一个 Flow 匹配时才记录关联；歧义时不猜测。

## 13. 复杂度

设：

- `n`：包数。
- `F`：活动流数。
- `W`：窗口内相关事件数。
- `E`：证据上限。
- `B`：非空时间桶数。
- `H`：涉及 IP 数。

主要成本：

```text
稳定排序: O(n log n)
FlowManager: O(n log F) 摊销
超时堆: 每个事件 O(log F)
TrafficStatistics: O(n + H + B)
R001–R003: 增量窗口维护约 O(n,
    事件生成时代表性证据构建最多 O(E))
Top 排序: O(H log H + F log F)
```

100,000 包性能样本为单流、低唯一实体场景，不代表大量唯一流的最坏情况。

## 14. 语义边界

- R001–R003 属异常行为检测实验规则。
- 规则命中不等于攻击成功确认。
- 不进行 IPv4 分片重组。
- 不进行 TCP 字节流重组。
- 不实现完整 TCP 状态机。
- 检测阈值未经真实攻击数据集校准。
