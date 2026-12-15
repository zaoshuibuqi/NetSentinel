# NetSentinel V0.1 性能基准

## 1. 测试环境

| 项目 | 实测值 |
|---|---|
| Python | CPython 3.14.0 |
| 解释器 | 项目内相对路径 `.venv\Scripts\python.exe` |
| 操作系统 | Windows 11 10.0.26300 |
| 架构 | AMD64 |
| 处理器标识 | Intel64 Family 6 Model 183 Stepping 1 |
| 逻辑 CPU 数量 | 24 |
| Flask | 3.1.3 |
| Werkzeug | 3.1.9 |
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

### 计时关系说明

分阶段耗时与完整分析耗时来自不同测量运行，不能直接相加，也不能用各阶段除以
完整分析时间绘制“百分比耗时饼图”。

100,000 包分阶段耗时按表相加为：

```text
0.327986 + 2.887750 + 6.759866
+ 0.371913 + 1.311245 + 0.014890
= 11.673650 s
```

而原始记录中的独立完整分析测量为 10.773627 s。两者差异来自：

- 完整分析会重新执行整条流水线，不是复用分阶段测量中的对象。
- 分阶段测量与完整分析位于同一次样本临时运行中，但使用不同的数据库文件。
- 文件缓存、分配器状态和单次运行波动会影响独立测量。
- AnalysisService 包含应用程序编排和数据库初始化等额外范围。
- 分阶段 SQLite 计时只覆盖完成结果原子保存，不覆盖完整 Run 管理。

因此阶段结果用于识别相对瓶颈，完整分析耗时用于端到端性能观察。阶段耗时之间
不是完整分析的同一次运行分解，不能相加后计算各阶段占完整分析时间的百分比。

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

### 100,000 包完整分析补充记录

以下三次记录使用相同的 100,000 包合成 PCAP 结构和结果规模：

- 文件大小：8,700,024 字节。
- SHA-256：`8f53a443616d6be62ed8b00c0484e9c56f2d9dc3a0c9e69aa2a4f6991ad2428d`。
- 结果：1 个流、0 条告警、completed。
- Python 峰值分配：92,081,958 字节。

| 记录 | 完整分析耗时 | 记录可信度与运行条件 |
|---|---:|---|
| T13 原始基准 | 10.773627 s | 正式 Python 3.14 环境下的原始完整记录，包含分阶段结果；属于单次运行 |
| T15.2 截图记录 | 4.156947 s | 来自 [13_benchmark.png](screenshots/13_benchmark.png)；截图未包含解释器、命令、主机负载、电源方案等完整信息，运行条件未能完整确认 |
| 本次性能审计隔离复测 | 9.843320 s | 使用原 `.venv` 和默认 `python -m tools.benchmark` 入口独立运行；样本、哈希、流数和内存一致，但未进行多次受控重复 |

T15.2 截图记录比 T13 原始基准快约 2.59 倍，但本次审计复测未复现该耗时。
当前没有证据表明分析代码、检测规则或完整处理路径发生了性能优化，也没有足够
证据确认 4.156947 秒的具体差异原因。

三次结果均为不同条件下的独立单次记录，不构成受控重复实验，不计算稳定中位数，
也不能据此推导稳定吞吐率。后续应在固定电源方案、较少后台负载和相同执行命令
下进行多次重复实验，再使用中位数、最小值和最大值描述性能。

## 5. 性能分析

- 1,000 包完整分析实测约 0.073 秒。
- 10,000 包完整分析实测约 0.455 秒。
- 100,000 包完整分析保留 10.773627 秒、4.156947 秒和 9.843320 秒三次独立记录；
  其中 4.156947 秒记录条件不完整。
- 包解析、FlowManager 和检测是主要阶段；SQLite 保存单流结果耗时很小。
- 内存随完整 PacketObservation 和统计容器增长，100,000 包时 Python 峰值约 88 MiB。
- `tracemalloc` 会使分配密集路径明显变慢，因此其耗时仅用于内存测量，不作为性能耗时。
- 当前数据不足以计算稳定吞吐率，也不支持“性能提升”结论。

## 6. 性能限制

- 基准使用单一重复 TCP 流，主要反映高包数、低流数的解析与窗口处理性能。
- 大量唯一流会增加 FlowRecord、FlowKey、Heap 和统计对象数量，不能直接外推本表吞吐。
- 使用合成报文，不含真实网络中复杂的随机长度、乱序、重传和协议组合。
- 未测量磁盘缓存冷启动、机械硬盘、虚拟磁盘或杀毒软件扫描开销。
- 未记录完整进程 RSS；Python 峰值分配不等同于操作系统总内存。
- Flask 上传分析为同步执行，Web 请求等待时间还包含 HTTP 与浏览器层。
- 自动化测试通过表示已知软件行为符合断言，不代表真实攻击检测准确率。
- 0 字节文件和具有合法 PCAP 头但零记录的文件具有不同语义。两者均已有自动化
  回归测试：前者被明确拒绝，后者作为合法空捕获完成分析并产生零包、零流和零告警。

本基准数据来自正式 Python 3.14 虚拟环境的实际运行，不使用估算值。
