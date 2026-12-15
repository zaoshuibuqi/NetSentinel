# NetSentinel V0.1 用户操作手册

## 1. 使用范围

NetSentinel 仅用于本地、离线、已授权 PCAP 分析。不得用于未授权网络采集或主动
攻击。R001–R003 输出是异常行为嫌疑，不是攻击成功结论。

## 2. 环境要求

- Windows 11，本项目正式测试环境为 64 位。
- Python 3.14.0。
- 项目虚拟环境 `.venv`。
- 依赖见 [requirements.txt](../requirements.txt)。

激活虚拟环境：

```powershell
.\.venv\Scripts\Activate.ps1
```

安装依赖：

```powershell
python -m pip install -r requirements.txt
```

固定版本：

```text
scapy==2.8.0
Flask==3.1.3
Werkzeug==3.1.9
pytest==9.2.0
```

## 3. 数据库初始化

默认数据库：

```text
data/netsentinel.db
```

不需要手工执行 SQL。首次运行 CLI 或 Web 时，应用会：

1. 创建数据库目录。
2. 初始化 Schema V2。
3. 重复初始化时使用 `IF NOT EXISTS`。
4. 保留已有 Run、Flow、Statistics 和 Alerts。

自定义数据库路径时，`--db` 必须放在 CLI 子命令之前：

```powershell
python -m cli.commands --db data/custom.db runs
```

## 4. CLI 分析

分析经典 PCAP：

```powershell
python -m cli.commands analyze sample.pcap
```

可配置 Top N 和趋势时间桶：

```powershell
python -m cli.commands analyze sample.pcap --top-n 20 --bucket-seconds 60
```

成功时输出 JSON，包括：

- run_id
- 文件名和 SHA-256
- 开始/完成时间
- total_packets
- total_bytes
- total_flows
- alerts

分析失败时返回退出码 1，并将已创建的任务标记为 failed。

## 5. CLI 查询

### Run

```powershell
python -m cli.commands runs
python -m cli.commands runs --limit 20 --offset 20
```

### TrafficStatistics

```powershell
python -m cli.commands stats <run_id>
```

### Flow

```powershell
python -m cli.commands flows <run_id>
python -m cli.commands flows <run_id> --ip 192.0.2.1
python -m cli.commands flows <run_id> --protocol TCP
python -m cli.commands flows <run_id> --start-us 1700000000000000 --end-us 1700000060000000
python -m cli.commands flows <run_id> --limit 20 --offset 20
```

Flow 时间过滤采用区间重叠：

```text
last_seen_us >= start_us
AND first_seen_us <= end_us
```

### Alert

```powershell
python -m cli.commands alerts <run_id>
python -m cli.commands alerts <run_id> --rule R001
python -m cli.commands alerts <run_id> --severity high
python -m cli.commands alerts <run_id> --status open
python -m cli.commands alert <alert_id>
```

更新状态：

```powershell
python -m cli.commands alert-status <alert_id> acknowledged
python -m cli.commands alert-status <alert_id> resolved
```

状态内部值仍为：

```text
open
acknowledged
resolved
```

## 6. 启动 Web

激活虚拟环境后：

```powershell
python app.py
```

浏览器访问：

```text
http://127.0.0.1:5000/
```

健康检查：

```text
http://127.0.0.1:5000/api/health
```

可配置会话密钥：

```powershell
$env:NETSENTINEL_SECRET_KEY = "使用足够长的随机值"
```

未配置时应用每次启动生成新的进程级随机密钥。重启后旧浏览器会话需要重新建立。

## 7. Web 页面

### 态势总览

显示：

- 数据包总数、流量总量、网络流总数。
- 告警总数、高危告警、待处理告警。
- 包数/字节数流量趋势。
- 告警严重程度、协议分布。
- 最近任务和最近告警。

无数据时显示空状态，不显示虚构指标。

### 流量导入

1. 选择 `.pcap` 文件。
2. 设置排行数量和趋势时间桶。
3. 点击“开始本地分析”。
4. 成功后进入任务详情。

限制：

- 仅经典 PCAP。
- 仅 Ethernet。
- 最大 64 MiB。
- 最大 100,000 个记录。

上传文件使用随机服务器名，原始上传文件在分析结束后删除。

### 分析任务

查看历史任务、状态、文件、时间、包数、字节数、流数和告警数，并支持分页。

### 任务详情

展示：

- 文件信息和 SHA-256。
- 数据质量和解析状态。
- TrafficStatistics。
- IPv4/TCP/UDP/ICMP/DNS 分层统计。
- DNS 唯一名称。
- Top IP、Top Flow。
- 关联 Flow 和 Alert 入口。

### 网络流分析

支持：

- IP 精确过滤。
- TCP/UDP/ICMP 协议过滤。
- 微秒时间范围过滤。
- 分页。

### 安全告警

支持按任务、规则、严重程度、处理状态和源 IP 过滤。告警详情展示：

- 规则和严重程度。
- 实际观测值与触发阈值。
- 首次/末次时间。
- 数据包序号、Flow ID、IP、端口等结构化证据。
- 关联网络流。

未修改数据库中的历史英文告警记录；中文界面根据 Rule ID 和结构化证据生成中文
展示。

状态操作：

- “确认告警”：open → acknowledged。
- “结束处理”：open/acknowledged → resolved。
- resolved 为终态。

POST 操作受 CSRF 保护。

## 8. 常见错误

### `.venv` 无法启动

检查 `.venv/pyvenv.cfg` 指向的 Python 3.14 是否仍存在。不要随意安装不兼容依赖
覆盖现有虚拟环境。

### PCAP 文件为空

0 字节文件会被拒绝。获得明确异常或 Web “分析未完成”提示。

### PCAP 格式不支持

当前不读取 PCAPNG。文件必须具有经典 PCAP magic，版本 2.3/2.4，Ethernet link
type。

### 文件过大或包数过多

- 64 MiB 文件上限。
- 100,000 记录上限。

超限会失败，不会静默截断后报告完整成功。

### 没有告警

没有告警不代表流量绝对正常，只表示当前 R001–R003 在默认阈值下未命中。

### Web 提示 CSRF 校验失败

刷新页面后重新提交。若 Secret Key 改变，需要建立新会话。

### 数据库版本错误

当前只支持 Schema V2。高于 V2 的数据库会被拒绝，避免旧程序破坏新 Schema。

## 9. 测试和性能

完整回归：

```powershell
python -m pytest -q -p no:cacheprovider
```

性能基准：

```powershell
python -m tools.benchmark
```

详细结果：

- [测试报告](testing_report.md)
- [性能基准](performance_benchmark.md)

## 10. 使用边界

详细限制见 [project_limitations.md](project_limitations.md)。本项目是本地单用户
课程设计版本，不是生产级 NIDS，也不具备认证、多租户、高可用或公网部署保证。
