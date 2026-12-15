# NetSentinel V0.1

基于 Python 的离线网络流量分析与异常行为检测系统。

NetSentinel 读取授权经典 PCAP，标准化 Ethernet/IPv4/TCP/UDP/ICMP/DNS 元数据，
聚合双向网络流，计算流量统计，执行 R001–R003 滑动窗口检测，并通过 SQLite、CLI
和中文 Flask Web 页面提供结果。

> 规则命中表示疑似异常行为，不代表已经确认攻击成功。本项目为本地单用户课程
> 设计版本，不是生产级 NIDS。

## 主要功能

- 经典 PCAP 文件读取、SHA-256、文件稳定性和输入限制。
- PacketObservation 协议字段标准化。
- 双向 FlowKey、方向计数、空闲超时和流实例切分。
- 全局、L3/L4/L7、DNS、时间桶和 Top N 统计。
- R001 TCP SYN 洪泛嫌疑检测。
- R002 TCP/UDP 端口扫描嫌疑检测。
- R003 主机扫描嫌疑检测。
- 告警去重、结构化证据和状态管理。
- SQLite Schema V2、Repository 和事务持久化。
- JSON 输出 CLI。
- 简体中文 Web 页面和原生 SVG 趋势图。

## 技术栈

- Python 3.14.0
- Scapy 2.8.0
- Flask 3.1.3
- Werkzeug 3.1.9
- SQLite
- pytest 9.2.0

## 安装

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Web 启动

```powershell
python app.py
```

打开：

```text
http://127.0.0.1:5000/
```

默认数据库：

```text
data/netsentinel.db
```

可选会话密钥：

```
$env:NETSENTINEL_DATABASE_PATH = "$PWD\data\netsentinel.db"
```

```powershell
$env:NETSENTINEL_SECRET_KEY = "使用足够长的随机值"
```

未设置时应用每次启动生成进程级随机密钥。

## PCAP 上传

Web 页面“流量导入”支持：

- 经典 PCAP。
- Ethernet 链路。
- 最大 64 MiB。
- 最大 100,000 记录。

上传文件使用随机服务器文件名，分析后删除；原始用户文件名不参与服务器路径。

## CLI

分析 PCAP：

```powershell
python -m cli.commands analyze sample.pcap
```

查询任务、统计、流和告警：

```powershell
python -m cli.commands runs
python -m cli.commands stats <run_id>
python -m cli.commands flows <run_id> --ip 192.0.2.1 --protocol TCP
python -m cli.commands alerts <run_id> --severity high
python -m cli.commands alert <alert_id>
python -m cli.commands alert-status <alert_id> acknowledged
```

指定数据库：

```powershell
python -m cli.commands --db data/custom.db runs
```

`--db` 是全局参数，应放在子命令之前。

## 演示样本

使用固定时间戳和合成地址生成四份课程演示 PCAP：

```powershell
python -m tools.generate_demo_samples
```

默认输出到 `samples/demo/`，并生成 SHA-256、预期包数、流数和规则清单：

- [演示样本清单](samples/demo/manifest.json)
- [演示手册](docs/demo_guide.md)

生成器默认拒绝覆盖现有样本；确认重建时可使用 `--force`。样本仅用于离线合成
演示，不代表真实攻击捕获。

## Web 页面

- `/`：态势总览。
- `/upload`：PCAP 导入与分析。
- `/runs`：分析任务历史。
- `/runs/<run_id>`：任务详情、统计、DNS、Top IP 和 Top Flow。
- `/runs/<run_id>/flows`：网络流筛选和分页。
- `/alerts`：安全告警筛选。
- `/alerts/<alert_id>`：检测证据和状态处置。
- `/api/health`：健康检查。

## 检测规则

| 规则 | 默认窗口 | 默认条件 | 严重程度 |
|---|---:|---|---|
| R001 | 10 秒 | SYN≥100 且不同源 IP≥5 | high |
| R002 | 30 秒 | 不同目标端口≥20 | medium |
| R003 | 30 秒 | 不同目标 IPv4 主机≥20 | medium |

默认参数通过 `detection.rules.DetectionConfig` 配置。

## 测试

```powershell
python -m pytest -q -p no:cacheprovider
```

正式 Python 3.14 环境最近实测：

```text
210 passed
```

详细记录：[测试报告](docs/testing_report.md)

## 性能基准

```powershell
python -m tools.benchmark
```

可重复生成 1,000、10,000、100,000 包合成 PCAP，并测量读取/SHA、解析、流、统计、
检测、SQLite、完整分析和 Python 峰值内存。

详细记录：[性能基准](docs/performance_benchmark.md)

## 技术文档

- [系统架构](docs/architecture.md)
- [数据库设计](docs/database_design.md)
- [核心算法](docs/detection_algorithms.md)
- [关键设计决策](docs/design_decisions.md)
- [用户手册](docs/user_manual.md)
- [已知限制](docs/project_limitations.md)
- [开发者学习指南](docs/developer_learning_guide.md)
- [课程设计报告初稿](docs/course_design_report.md)
- [课程演示手册](docs/demo_guide.md)
- [系统测试报告](docs/testing_report.md)
- [性能基准](docs/performance_benchmark.md)
- [真实界面截图](docs/screenshots/)
- [变更记录](CHANGELOG.md)
- [发布检查清单](docs/release_checklist.md)

历史需求和总体规划文档保留在 `docs/`，用于追踪设计变化，不代表全部规划均已实现。

## 目录结构

```text
app.py                 Flask 启动入口
web/                   Flask 工厂、路由、共享 AnalysisService
templates/             中文 Jinja 页面
static/                本地 CSS、JavaScript 和 SVG 图表
core/                  模型、解析、流、统计和告警
detection/             R001–R003 滑动窗口检测
ingestion/             经典 PCAP 读取与校验
storage/               SQLite Schema 与 Repository
cli/                   argparse CLI
tools/                 可重复合成样本和性能基准
tests/                 自动化与系统验收测试
samples/demo/          课程演示合成 PCAP 和 SHA-256 清单
docs/screenshots/      实际运行界面截图
docs/                  需求、设计、测试、性能、报告和学习材料
```

## 已知限制

- 只支持经典 PCAP、Ethernet 和 IPv4。
- 不支持 PCAPNG、IPv6、VLAN、分片重组和 TCP 字节流重组。
- 未实现完整 TCP 状态机。
- DNS 仅提取 UDP 53 端口第一个问题的基础元数据。
- 检测阈值未经真实攻击数据集校准。
- 未测量真实攻击检出率、误报率和长期稳定性。
- 性能样本以单流高包数为主，不代表大量唯一流的最坏情况。
- 本地单用户部署，无认证、多租户和生产级高可用。

完整说明：[项目已知限制](docs/project_limitations.md)

## 许可证

当前未添加开源许可证。未获得明确许可前，不应自行声明开源授权。
