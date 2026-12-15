# NetSentinel V0.1 演示手册

本文用于课程演示。所有样本均为离线合成 PCAP，不代表真实攻击捕获。

## 1. Python 环境

项目正式环境：

```text
Python 3.14.0
scapy==2.8.0
Flask==3.1.3
Werkzeug==3.1.9
pytest==9.2.0
```

激活项目虚拟环境：

```powershell
.\.venv\Scripts\Activate.ps1
```

如需重新安装依赖：

```powershell
python -m pip install -r requirements.txt
```

## 2. 生成演示样本

现有生成器：

```text
tools/pcap_samples.py
tools/generate_demo_samples.py
```

首次生成：

```powershell
python -m tools.generate_demo_samples
```

默认输出到：

```text
samples/demo/
```

生成器默认拒绝覆盖现有文件。明确需要重建时：

```powershell
python -m tools.generate_demo_samples --force
```

样本和 SHA-256 清单：

```text
samples/demo/manifest.json
```

## 3. 独立演示数据库

课程演示建议使用独立数据库，不清理、不覆盖现有数据库。

CLI 参数：

```powershell
--db data/netsentinel_demo.db
```

Web 环境变量：

```powershell
$env:NETSENTINEL_DATABASE_PATH = (Join-Path $PWD 'data\netsentinel_demo.db')
$env:NETSENTINEL_UPLOAD_FOLDER = (Join-Path $PWD 'data\demo_uploads')
```

默认正式数据库仍为：

```text
data/netsentinel.db
```

演示环境变量只作用于当前 PowerShell 进程，不会修改默认数据库。

## 4. 启动 Web

在项目根目录：

```powershell
.\.venv\Scripts\Activate.ps1
$env:NETSENTINEL_DATABASE_PATH = (Join-Path $PWD 'data\netsentinel_demo.db')
$env:NETSENTINEL_UPLOAD_FOLDER = (Join-Path $PWD 'data\demo_uploads')
$env:NETSENTINEL_SECRET_KEY = "请使用本次演示的随机长字符串"
python app.py
```

打开：

```text
http://127.0.0.1:5000/
```

## 5. 样本和实际结果

| 文件 | SHA-256 | 包数 | 流数 | 实际告警 |
|---|---|---:|---:|---|
| `demo_normal.pcap` | `c7626be463123269aa5202608f00f0f0c26c618848e8d4134a0b701cf45f04fb` | 4 | 2 | 0 |
| `demo_syn_suspicion.pcap` | `691f3387ef0a695b16f221a32127d285f29bd1bad5674e1d9a9260cd1029e9c7` | 120 | 5 | R001×1 |
| `demo_port_scan.pcap` | `b6351ca613cba89fd1583fde21738f6c8232ac7052b3afebff6ddc9c86101b8b` | 20 | 20 | R002×1 |
| `demo_host_scan.pcap` | `e8d4b7fe8f0c7ead1aed9539d558072b0aed97acac3609eea8da19a37bc7834a` | 20 | 20 | R003×1 |

实际有效字节：

- normal：259 字节。
- SYN：6,480 字节。
- port scan：1,080 字节。
- host scan：1,080 字节。

以上数字来自正式 Python 3.14 环境实际运行。

## 6. Web 导入步骤

对四份样本重复：

1. 打开“流量导入”。
2. 选择 `samples/demo/demo_normal.pcap`。
3. 排行数量保持 10。
4. 趋势时间桶保持 60 秒。
5. 点击“开始本地分析”。
6. 成功后记录 Run ID。

建议导入顺序：

```text
正常流量
SYN 异常
端口扫描
主机扫描
```

## 7. Dashboard 查看

返回“态势总览”：

- 确认总包数、流量总量、网络流总数。
- 查看告警总数、高危和待处理告警。
- 查看流量变化趋势。
- 在最近分析任务中确认四份样本。
- 在最近安全告警中查看 R001–R003。

四份样本全部导入后，预期合计：

- 数据包 164。
- 网络流 47。
- 有效流量字节 8,899（页面约显示 8.7 KiB）。
- 告警 3，分别为 R001、R002、R003 各 1 条。

## 8. Run Detail 查看

从最近任务进入各 Run：

- `demo_normal.pcap`：2 个流，无告警。
- `demo_syn_suspicion.pcap`：5 个流，1 条 R001。
- `demo_port_scan.pcap`：20 个流，1 条 R002。
- `demo_host_scan.pcap`：20 个流，1 条 R003。

展示数据质量、协议层、DNS、Top IP、Top Flow 和时间趋势。

## 9. Flows 查看

在 Run Detail 点击“查看网络流”：

- 输入源 IP。
- 使用协议筛选。
- 输入微秒时间范围。
- 验证分页。

端口扫描样本会显示 20 个不同目的端口的 TCP 流。

主机扫描样本会显示 20 个不同目标 IPv4 的 TCP 流。

## 10. Alerts 查看

打开“安全告警”：

- 四份样本合计 3 条告警。
- R001 严重程度 high。
- R002、R003 严重程度 medium。
- 默认状态均为 open，中文显示“待处理”。

可使用：

- 任务 ID。
- 规则。
- 严重程度。
- 状态。
- 源 IP。

进行筛选。

## 11. 告警证据

点击“查看详情”：

- R001：120 个命中、阈值为 100、5 个源 IP。
- R002：20 个不同目的端口、阈值为 20。
- R003：20 个不同目标 IPv4、阈值为 20。

历史数据库中的英文告警不在数据库内改写，Web 根据规则 ID 和结构化证据显示中文。

证据列表上限为 100；R001 的 120 次命中会显示 `truncated=true` 和完整
`matched_count=120`。

## 12. 状态操作

在告警详情：

1. 点击“确认告警”。
2. 确认弹窗后，状态变为“已确认”。
3. 点击“结束处理”。
4. 状态变为“已处理”。
5. 已处理告警不能再回到待处理。

所有状态修改使用 POST 和 CSRF Token。

## 13. 分析任务状态

“分析任务”页面显示：

- 已完成
- 分析中
- 分析失败

正常演示样本应全部为“已完成”。失败分析不会显示为 completed。

## 14. 服务重启恢复

1. 记录一个 Run ID 和 Alert ID。
2. 停止 Flask。
3. 保持相同的 `NETSENTINEL_DATABASE_PATH`。
4. 重新启动 Flask。
5. 重新打开 Run 和 Alert 详情。

结果应仍然存在，证明 SQLite 持久化恢复。

## 15. CLI 示例

使用同一演示数据库：

```powershell
python -m cli.commands --db data/netsentinel_demo.db analyze samples/demo/demo_normal.pcap
python -m cli.commands --db data/netsentinel_demo.db runs
python -m cli.commands --db data/netsentinel_demo.db flows <run_id>
python -m cli.commands --db data/netsentinel_demo.db alerts <run_id>
python -m cli.commands --db data/netsentinel_demo.db stats <run_id>
```

CLI 自动检测阈值与 Web 相同。

## 16. 常见问题

### 生成器拒绝覆盖

这是保护现有样本。确认需要重建后使用 `--force`。

### 看不到新样本

确认 Web 进程启动前已设置 `NETSENTINEL_DATABASE_PATH`。

### 误用正式数据库

关闭 Web 后重新设置演示数据库环境变量并启动；不要删除正式数据库。

### 没有告警

确认运行的是对应的异常样本，而不是 normal 样本。

### 时间显示为 UTC

页面统一以 UTC 展示捕获事件时间。

## 17. 建议截图顺序

1. 项目启动和 Web 首页。
2. 四份样本的导入页面。
3. Dashboard 总体指标和最近任务。
4. normal Run Detail。
5. R001 告警详情。
6. R002 告警详情。
7. R003 告警详情。
8. Flow 协议筛选。
9. 告警状态确认和结束处理。
10. 服务重启后的历史任务。
11. CLI analyze 输出。
12. `pytest` 全量通过。
13. `tools/benchmark.py` 性能输出。

截图应使用实际运行页面，不生成虚构界面。
