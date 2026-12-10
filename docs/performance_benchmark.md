# NetSentinel V0.1 性能基准

## 1. 测试环境

| 项目 | 实测值 |
|---|---|
| Python | CPython 3.14.0 |
| 解释器 | `D:\Projects\NetSentinel\.venv\Scripts\python.exe` |
| 操作系统 | Windows 11 10.0.26300 |
| 架构 | AMD64 |
| 处理器标识 | Intel64 Family 6 Model 183 Stepping 1 |
| 逻辑 CPU 数量 | 24 |
| Flask | 3.1.3 |
| Scapy | 2.8.0 |
| pytest | 9.2.0 |

## 2. 可重复生成方式

样本与测量代码：

```text
tools/pcap_samples.py
tools/benchmark.py
```

执行：

```powershell
.\.venv\Scripts\python.exe -m tools.benchmark
```

样本包含固定 Ethernet/IPv4/TCP 报文，重复形成单一 TCP ACK 流，时间戳间隔 1 ms。所有文件写入自动清理的临时目录。

测试规模：

- 小型：1,000 包。
- 中型：10,000 包。
- 大型：100,000 包，等于 V0.1 数据包上限。

## 3. 测量方法

- 计时使用 `time.perf_counter()`。
- PCAP Inspect：文件校验、记录扫描和 SHA-256。
- Parse：`iter_pcap_packets` 加协议标准化。
- Flow：稳定排序、FlowManager 聚合和输入结束关闭。
- Statistics：TrafficStatistics 构建。
- Detection：R001–R003 检测和 Alert 去重。
- SQLite：创建 Run 后，原子保存 Run completed 状态、Flow、Statistics 和 Alerts。
- Complete Analysis：`AnalysisService.analyze_path()` 完整链路。
- 完整分析耗时单独无内存追踪测量，避免 `tracemalloc` 失真。
- 峰值内存另跑一次使用 `tracemalloc`，记录 Python 分配峰值，不是操作系统总 RSS。

## 4. 实测结果

### 小型：1,000 包

- 文件大小：87,024 字节。
- SHA-256：`d13d8a4590d172d81f366e2e2a38a4cede7f1f20ab5b03107d6295084eab37ef`
- 结果：1 流、0 告警、completed。

| 阶段 | 实测耗时 |
|---|---:|
| PCAP Inspect + SHA-256 | 0.001578 s |
| Packet Parse | 0.009750 s |
| Flow Aggregation | 0.026269 s |
| Statistics | 0.001427 s |
| Detection + Alert Merge | 0.003692 s |
| SQLite Atomic Persistence | 0.008406 s |
| Complete Analysis | 0.073045 s |

- 追踪模式下完整分析耗时：0.191354 s。
- Python 峰值分配：902,674 字节，约 0.86 MiB。

### 中型：10,000 包

- 文件大小：870,024 字节。
- SHA-256：`bac7561d76970a9641174f864cddb4bca3e635bb9d2f5048286a998ae571140c`
- 结果：1 流、0 告警、completed。

| 阶段 | 实测耗时 |
|---|---:|
| PCAP Inspect + SHA-256 | 0.012432 s |
| Packet Parse | 0.093840 s |
| Flow Aggregation | 0.258106 s |
| Statistics | 0.013123 s |
| Detection + Alert Merge | 0.035479 s |
| SQLite Atomic Persistence | 0.007432 s |
| Complete Analysis | 0.455008 s |

- 追踪模式下完整分析耗时：3.779663 s。
- Python 峰值分配：9,200,202 字节，约 8.77 MiB。

### 大型：100,000 包

- 文件大小：8,700,024 字节。
- SHA-256：`8f53a443616d6be62ed8b00c0484e9c56f2d9dc3a0c9e69aa2a4f6991ad2428d`
- 结果：1 流、0 告警、completed。

| 阶段 | 实测耗时 |
|---|---:|
| PCAP Inspect + SHA-256 | 0.327986 s |
| Packet Parse | 2.887750 s |
| Flow Aggregation | 6.759866 s |
| Statistics | 0.371913 s |
| Detection + Alert Merge | 1.311245 s |
| SQLite Atomic Persistence | 0.014890 s |
| Complete Analysis | 10.773627 s |

- 追踪模式下完整分析耗时：47.654598 s。
- Python 峰值分配：92,081,958 字节，约 87.81 MiB。

## 5. 性能分析

- 1,000 包完整分析实测约 0.073 秒。
- 10,000 包完整分析实测约 0.455 秒。
- 100,000 包完整分析实测约 10.77 秒。
- 大型样本端到端吞吐约为每秒 9,280 个合成数据包。
- 包解析、FlowManager 和检测是主要阶段；SQLite 保存单流结果耗时很小。
- 内存随完整 PacketObservation 和统计容器增长，100,000 包时 Python 峰值约 88 MiB。
- `tracemalloc` 会使分配密集路径明显变慢，因此其耗时仅用于内存测量，不作为性能耗时。

## 6. 性能限制

- 基准使用单一重复 TCP 流，主要反映高包数、低流数的解析与窗口处理性能。
- 大量唯一流会增加 FlowRecord、FlowKey、Heap 和统计对象数量，不能直接外推本表吞吐。
- 使用合成报文，不含真实网络中复杂的随机长度、乱序、重传和协议组合。
- 未测量磁盘缓存冷启动、机械硬盘、虚拟磁盘或杀毒软件扫描开销。
- 未记录完整进程 RSS；Python 峰值分配不等同于操作系统总内存。
- Flask 上传分析为同步执行，Web 请求等待时间还包含 HTTP 与浏览器层。

本基准数据来自正式 Python 3.14 虚拟环境的实际运行，不使用估算值。
