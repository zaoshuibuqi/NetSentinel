# NetSentinel V0.1 发布检查清单

本清单只勾选已实际完成并具有当前证据的事项。未完成项不视为通过。

## 1. 功能验证 F01–F10

- [x] **F01 PCAP 输入**：合法、空、损坏、超限、大端/纳秒和文件变化测试通过。
- [x] **F02 协议解析**：Ethernet/IPv4/TCP/UDP/ICMP/DNS 及异常状态测试通过。
- [x] **F03 双向流**：正反向、超时、分片、run 隔离和容量测试通过。
- [x] **F04 统计与可视化**：统计、时间桶、Top N、SVG 图表和中文页面验证通过。
- [x] **F05 检测规则**：R001–R003 默认阈值和滑动窗口测试通过。
- [x] **F06 告警与证据**：去重、状态、证据有界和 Web 处置测试通过。
- [x] **F07 SQLite**：V1→V2、事务、级联、重新打开和参数化查询测试通过。
- [x] **F08 Web**：Dashboard、上传、Runs、Run Detail、Flows、Alerts 页面验证通过。
- [x] **F09 任务入口**：CLI/Web 共用 AnalysisService；任务删除 UI 已存在，级联测试通过。
- [ ] **F10 课程交付**：报告初稿、文档、样本和界面截图已准备；个人信息、终端截图、Word/纸质材料仍未完成。

## 2. 正式环境

- [x] 使用原 `.venv`。
- [x] Python 3.14.0。
- [x] Scapy 2.8.0。
- [x] Flask 3.1.3。
- [x] pytest 9.2.0。
- [x] 完整回归 210 passed。
- [x] 0 failed。
- [x] 0 skipped。
- [x] 0 pytest warnings。
- [x] 最近实测耗时 5.16 秒。

## 3. 独立环境

- [x] 独立临时源码副本。
- [x] 不使用原 `.venv`、`.git` 或原数据库。
- [x] 使用正式 Python 3.14 创建独立虚拟环境。
- [x] 仅安装 requirements.txt 声明依赖。
- [x] pip check 无依赖冲突。
- [x] 独立环境 pytest `210 passed in 4.19s`。
- [x] 独立 SQLite 初始化。
- [x] 独立 CLI 分析。
- [x] 独立 Flask 启动。
- [x] 关键页面和静态资源 HTTP 200。
- [x] 前端未依赖 CDN 或外部 JavaScript。

## 4. 合法空 PCAP

- [x] 0 字节文件被明确拒绝。
- [x] 合法 PCAP 头 + 0 记录被 Reader 接受。
- [x] AnalysisService 完成 Run，统计为 0。
- [x] CLI 返回 completed、0 包、0 流、0 告警。
- [x] Web 上传返回 Run Detail，状态为 completed。
- [x] 数据库无流、无统计不一致或 completed 缺失。

## 5. 演示样本

- [x] `demo_normal.pcap` 已生成并实际分析。
- [x] `demo_syn_suspicion.pcap` 已生成并实际分析。
- [x] `demo_port_scan.pcap` 已生成并实际分析。
- [x] `demo_host_scan.pcap` 已生成并实际分析。
- [x] SHA-256 清单已生成。
- [x] 可重复生成命令已记录。
- [x] 样本全部为合成地址和离线数据。

## 6. 课程报告和截图

- [x] 课程设计报告 Markdown 初稿。
- [x] 架构、数据库、算法、用户和学习文档。
- [x] 7 张实际运行 Web 界面截图。
- [ ] 开发者姓名、学号、指导教师、课程和日期。
- [ ] CLI、pytest 和性能基准终端截图。
- [ ] 最终 Word/PDF 排版。
- [ ] 纸质材料。

## 7. 安全与隐私

- [x] SQL 参数化检查。
- [x] 上传路径和扩展名检查。
- [x] CSRF 检查。
- [x] Secret Key 支持环境变量。
- [x] HTML 自动转义检查。
- [x] 缓存、日志、数据库和PCAP默认忽略规则检查。
- [x] 当前 Git 跟踪文件无 API Key、私钥或密码模式。
- [x] Git 历史未发现已跟踪数据库、PCAP 或私钥扩展名。
- [ ] 公开仓库前移除或隔离私有规划文档。
- [ ] 公开仓库前确认课程报告和个人信息可见性。
- [ ] 项目名称冲突处理决定。
- [ ] 开源许可证选择。

## 8. 名称冲突

公开索引查询发现多个同名网络/安全相关项目，包括 GitHub 上的 Python、C#、
JavaScript 等 NetSentinel 项目，以及 PyPI 已存在的 `netsentinel` 包。

- [ ] 确认是否重命名或增加限定词。
- [ ] 确认仓库默认私有或公开。
- [ ] 确认 PyPI 包名是否发布。

## 9. Git 与发布

- [ ] 确认最终待提交文件范围。
- [ ] 排除私有规划、个人答案、缓存和本地数据。
- [ ] 完成阶段提交。
- [ ] 创建 `v0.1.0` 标签。
- [ ] 创建 GitHub Release。
- [ ] 决定许可证。
- [ ] 确认公开发布条件。

本次 T15.1 按用户要求未执行 commit、push、tag 或 Release。

## 10. 课程电子和纸质材料

建议电子提交范围：

- [ ] `course_design_report` 最终版。
- [x] 完整源代码当前工作副本。
- [x] README。
- [x] requirements.txt。
- [x] 必要技术文档。
- [x] 自动化测试。
- [x] 合成演示样本或生成方法。
- [x] 7 张实际运行 Web 界面截图。
- [ ] CLI、pytest 和性能基准终端截图。

以下文件或目录不得进入课程电子提交包。当前只完成隔离规则检查和独立源码副本
验证，最终课程提交包尚未组装，因此不把“打包排除”标记为已完成。

- [x] `.venv` 已由 `.gitignore` 排除 Git 跟踪，独立源码副本未包含。
- [x] `.git` 已由独立源码副本排除。
- [x] `__pycache__` / `.pytest_cache` 已由 `.gitignore` 排除。
- [ ] 私有规划文档（尚未从公开提交范围排除）
- [x] 当前未跟踪本地数据库；`data/` 已由 `.gitignore` 排除。
- [x] 当前 Git 跟踪文件未发现密钥或明显敏感数据。
- [x] 无关运行缓存已在 Git 层识别并排除。

“已由 `.gitignore` 排除”只表示不会正常进入新的 Git 提交，不表示私有文件已经
从课程提交目录或既有 Git 历史中物理移除。组装最终电子包时仍需人工核对。
