# NetSentinel V0.1 T13 系统测试与质量验收报告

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

所有最终测试和性能测量均使用项目正式 `.venv`，没有创建替代 Python 环境。

## 2. 测试范围

本次验收覆盖：

- PCAP 输入验证、SHA-256 和文件指纹。
- PacketObservation 协议解析。
- 双向 FlowKey、FlowRecord 和 FlowManager。
- TrafficStatistics 与端到端 Aggregation。
- SQLite Schema V2、Run、Flow、Statistics、Alert 和事务。
- R001、R002、R003 检测规则及证据。
- Alert 去重、状态转换和持久化。
- CLI 分析与查询。
- Flask Dashboard、上传、Runs、Flows、Alerts 和中文界面。

## 3. 完整回归结果

执行命令：

```powershell
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider
```

实测结果：

```text
205 passed in 3.95s
```

| 指标 | 数量 |
|---|---:|
| 测试总数 | 205 |
| 通过 | 205 |
| 失败 | 0 |
| pytest 警告 | 0 |
| 实际耗时 | 3.95 秒 |

未使用跳过测试、降低断言或屏蔽回归的方式获得结果。

## 4. 可重复端到端测试样本

生成模块：

```text
tools/pcap_samples.py
```

系统验收测试：

```text
tests/test_system_acceptance.py
```

所有样本均使用固定时间戳、保留地址和合成报文生成，不代表真实攻击捕获。

| 场景 | 输入包数 | 预期流数 | 预期规则 | 实际结果 |
|---|---:|---:|---|---|
| 正常 TCP/UDP | 4 | 2 | 无 | 4 包、2 流、无告警，通过 |
| DNS 查询与响应 | 2 | 1 | 无 | 查询 1、响应 1、唯一名称 1，通过 |
| R001 SYN 异常 | 120 | 5 | R001 | R001 告警 1，通过 |
| R002 端口扫描 | 20 | 20 | R002 | R002 告警 1，通过 |
| R003 主机扫描 | 20 | 20 | R003 | R003 告警 1，通过 |
| malformed | 1 | 0 | 无 | malformed 1、unassigned 1，通过 |
| partial | 1 | 1 | 无 | partial 1、assign 1，通过 |
| 空 PCAP | 0 字节文件 | 不分析 | 拒绝 | 抛出 AnalysisServiceError，无 Run，通过 |
| 非法 PCAP | 非法内容 | 不分析 | 拒绝 | 抛出 AnalysisServiceError，无 Run，通过 |

检测使用项目当前默认配置：

- R001：10 秒、100 SYN、5 个不同源。
- R002：30 秒、20 个不同目标端口。
- R003：30 秒、20 个不同目标主机。

## 5. 数据库与持久化验证

已验证：

- Analysis Run 创建并转换为 completed。
- 分析失败不会留下 completed 状态。
- Flow 批量保存和读取。
- TrafficStatistics JSON 保存和读取。
- Alert 保存、过滤和读取。
- Run 删除级联删除 Flow、Statistics 和 Alert。
- 事务失败整体回滚。
- Schema V1 升级到 V2 后保留历史数据。
- 数据库关闭并重新打开后 Run、Flow、Statistics 可恢复。
- `PRAGMA user_version = 2`。
- 每个连接启用 `PRAGMA foreign_keys = ON`。

测试未发现持久化数据与已提交分析结果不一致的情况。

## 6. 安全检查

### SQL 参数化

- 所有用户提供值均通过 SQLite 参数绑定。
- 动态 SQL 仅用于固定白名单列名和固定 WHERE 片段。
- IP、协议、状态、时间、分页和 run_id 均未拼接进 SQL 值。
- 注入式 IP 字符串测试未改变查询结果。

### PCAP 与上传

- 经典 PCAP 文件上限为 64 MiB。
- 数据包上限为 100,000。
- Flask multipart 请求上限高于文件上限，允许协议开销并由 PCAP Reader 执行精确限制。
- 只接受 `.pcap` 扩展名。
- 原始文件名经过 `secure_filename`。
- 服务器存储名使用随机 UUID，不使用用户路径。
- 上传目录位于 `data/uploads`，与正式数据库文件分离。
- 上传文件在分析成功或失败后删除。
- 文件格式、链路类型、空文件、损坏、SHA 和读取稳定性由 PCAP Reader 验证。

### Web 安全

- POST 请求启用 session CSRF Token。
- 告警状态只能通过 POST 修改。
- Jinja 自动转义保持启用，没有使用 `|safe` 或 `Markup`。
- Secret Key 优先读取 `NETSENTINEL_SECRET_KEY`；未配置时使用进程级随机值。
- 上传、CSRF、非法状态和大小超限均有自动化测试。
- 本项目定位为本地单用户应用，不提供生产级认证、多租户或公网安全承诺。

### 敏感文件

- `.gitignore` 排除 `.venv`、PCAP、PCAPNG、SQLite 数据库、日志和本地 data 内容。
- 当前 Git 跟踪的 data/samples 项只有 `.gitkeep`。
- 没有发现数据库、PCAP、密钥或环境文件被 Git 跟踪。

## 7. 已知问题与边界

- 项目是本地开发版，默认 Flask Server 不适合生产部署。
- 当前只支持 IPv4、经典 PCAP 和 Ethernet 链路。
- 不实现 IP 分片重组、TCP 字节流重组或完整 TCP 状态机。
- Web 分析在请求线程中同步执行。
- 没有用户认证、多租户、后台任务队列或分布式存储。
- 检测阈值为 V0.1 实验默认值，未使用真实攻击数据集校准。
- 只有合成流量测试，不能将结果解释为真实攻击检出率。
- 性能基准使用单个 TCP 流，不能代表大量唯一流的最坏情况。

## 8. 验收结论

在正式 Python 3.14 环境下，205 项自动化测试全部通过；端到端场景、数据库、事务、安全检查、CLI 和 Web 主要路径均达到 T13 验收要求。

建议通过 T13 系统级测试与 V0.1 质量验收，同时保留上述本地单用户和研究原型边界说明。
