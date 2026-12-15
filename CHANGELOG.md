# Changelog

本项目采用面向阶段交付的人工维护变更记录。V0.1 当前为**待发布**状态，尚未创建
正式发布日期、Git 标签或 GitHub Release。

## [Unreleased] - NetSentinel V0.1 Foundation

### 已实现

- 经典 PCAP 文件读取、SHA-256、大小/包数限制和文件稳定性检查。
- Ethernet、IPv4、TCP、UDP、ICMPv4 和基础 UDP DNS 元数据解析。
- PacketObservation 统一数据模型和 success/partial/unsupported/malformed 状态。
- 规范化双向 FlowKey、A→B/B→A 独立计数和空闲超时流实例切分。
- TCP 120 秒、UDP 30 秒、其他协议 120 秒默认空闲超时。
- FlowManager 活动流容量和完成流容量限制。
- 全局、L3/L4/L7、DNS、时间桶、Top IP 和 Top Flow 统计。
- R001 TCP SYN 洪泛嫌疑检测。
- R002 TCP/UDP 端口扫描嫌疑检测。
- R003 主机扫描嫌疑检测。
- 告警去重、严重程度、状态转换和有界结构化证据。
- SQLite Schema V2：Run、Flow、Statistics、Alert。
- V1→V2 迁移、外键、索引、级联删除和原子事务。
- JSON 输出 CLI：analyze、runs、flows、stats、alerts、alert、alert-status。
- 简体中文 Flask Web：态势、导入、任务、流、告警和证据页面。
- CLI 与 Web 共用 AnalysisService。
- Web 上传安全文件名、大小限制、CSRF 和临时文件清理。
- 通过 Web 删除分析任务及其关联数据。
- 可重复合成 PCAP 样本与性能基准工具。

### 测试与验收

- 正式 Python 3.14.0 环境最新完整回归：`210 passed in 5.16s`。
- 失败 0。
- skipped 0。
- pytest 警告 0。
- 独立源码副本、独立虚拟环境和 requirements.txt 依赖复测：
  `210 passed in 4.19s`。
- 独立环境 CLI 分析、SQLite 初始化、Flask 页面和静态资源验证通过。
- 合法零记录 PCAP 在 Reader、Service、CLI、Web 中语义一致。

### 性能记录

原始合成单流 TCP ACK 基准：

- 1,000 包：完整分析 0.073045 秒，Python 峰值分配约 0.86 MiB。
- 10,000 包：完整分析 0.455008 秒，Python 峰值分配约 8.77 MiB。
- 100,000 包 T13 原始基准：完整分析 10.773627 秒，Python 峰值分配约 87.81 MiB。

100,000 包后续独立实测记录：

- T15.2 截图记录：完整分析 4.156947 秒，运行条件不完整。
- 性能审计隔离复测：完整分析 9.843320 秒。

三次记录的文件大小、SHA-256、流数、告警数和 Python 峰值分配相同，但均为不同
条件下的独立单次观察，不计算稳定中位数。审计复测未复现 T15.2 截图耗时，当前
没有证据表明发生了代码优化或版本性能提升。

完整方法见 [performance_benchmark.md](docs/performance_benchmark.md)。

### 已知限制

- 仅支持经典 PCAP、Ethernet、IPv4。
- 不支持 PCAPNG、IPv6、VLAN、分片重组和 TCP 字节流重组。
- 不实现完整 TCP 状态机。
- DNS 只提取 UDP 53 端口第一个问题的基础元数据。
- 检测阈值为实验默认值，未使用真实攻击数据集校准。
- 自动化测试通过不代表攻击检测准确率。
- 性能样本为单流合成数据，不代表大量唯一流最坏情况。
- 本地单用户、无生产认证、多租户和高可用。

详细限制见 [project_limitations.md](docs/project_limitations.md)。

### 尚未完成

- 正式课程报告个人字段。
- CLI、测试和性能终端截图。
- 最终 Word/PDF 与纸质材料。
- 开源许可证选择。
- 公开仓库内容清理和组织决策。
- Git 阶段提交、v0.1.0 标签和正式 Release。
