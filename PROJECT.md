# 项目说明：多源开源漏洞数据聚合系统

## 目标与范围

本项目是《软件开源开发》课程的可运行原型。它从 OSV、NVD、GitHub Advisory、CISA KEV 获取公开漏洞记录，并支持 CNNVD 官方 XML/ZIP/TAR.GZ 快照的离线导入；统一查询时保留每个来源的原始内容、历史修订和证据，不把不同来源的 CVSS、描述或受影响范围覆盖成单一值。CNNVD 默认通过官方年度数据包下载完整数据，也支持显式 ID 的有界批量详情下载和单条详情下载。CNNVD 登录默认使用无浏览器的官方 API 并在本地求解滑块，只有自动尝试失败才回退到可见 Chrome 人工登录；整包下载仍以账号的平台下载权限为准，项目不绕过该权限。项目提供命令行、只读 REST API 和周期调度，不包含图形网页或生产级高可用部署。

## 技术与结构

- Python 3.11+，SQLite（WAL、外键与索引），`httpx` 请求公开接口，`pydantic` 校验来源信封；标准库 HTTP 服务提供 JSON API。
- `src/vuln_aggregator/connectors/`：五个独立来源连接器；`schema.py`：标识提取与规范化；`db.py`：持久化、原始文件和修订；`matching.py`：硬关联、软候选、拆分与聚合视图；`service.py`：导入及同步；`scheduler.py`：持久化调度检查点；`backup.py`：可校验的跨盘备份与恢复；`slider.py`：CNNVD 拼图滑块的本地缺口定位；`cnnvd_auth.py`、`cnnvd_manual.py`：CNNVD API 登录与人工回退；`cnnvd_download.py`、`cnnvd_batch.py`、`cnnvd_packages.py`：单条、批量详情及官方整包下载；`cli.py`、`api.py`：对外入口。
- `tests/`：隔离、游标、来源解析、归并与拆分、历史、溯源、API 等测试。`examples/demo.py`：不联网的**合成演示数据**，不是任何官方数据源的真实漏洞。

## 数据链路与归并边界

`连接器 → 原始文件及 SHA-256 → SourceRecord → SourceRecordRevision → 来源断言 → Vulnerability → ResolvedView`

同步批次（SyncRun）记录成功、失败与隔离；成功时才推进 SyncCursor。相同内容再次抓取只增加观察记录，内容变更才创建新修订；旧修订和原始文件不覆盖。CVE、GHSA、OSV alias 等明确标识可建立有解释的硬关联；生态和包名重叠仅生成有数量上限的人工复核候选，不能自动归并；过于常见的包名会记录跳过原因而不生成海量配对。OSV upstream、related 保留为关系。当前修订失去共享标识时可拆分实体。查询结果带修订 ID、原始路径和 SHA-256，便于追溯。

## 安装与离线演示（Windows PowerShell）

首次安装、CNNVD 登录接管、磁盘空间与常见错误处理见 [快速开始](GETTING_STARTED.md)。

在仓库根目录执行：

```powershell
python -m pip install -e .
python examples/demo.py --db data/demo.db --raw-dir data/demo-raw
python -m vuln_aggregator --db data/demo.db status
python -m vuln_aggregator --db data/demo.db --raw-dir data/demo-raw show CVE-2099-12345
python -m vuln_aggregator --db data/demo.db --raw-dir data/demo-raw serve --host 127.0.0.1 --port 8000
```

在另一个终端访问 `http://127.0.0.1:8000/health`、`http://127.0.0.1:8000/vulnerabilities/CVE-2099-12345` 和 `http://127.0.0.1:8000/records/osv/OSV-2099-demo/revisions`。演示库含四个硬关联来源、两版 OSV 历史和一个只生成软候选的同包名记录；重复运行脚本不会增加 OSV 修订。服务只应在本机可信环境运行，默认无认证，不得直接暴露公网。

可用 `python -m vuln_aggregator --db data/demo.db --raw-dir data/demo-raw ingest-file --source cnnvd --file tests/cnnvd_fixture.xml` 展示 XML 解析；此文件是**合成测试样本**。另有官网真实详情 XML 单条和批量下载、以及官方年度整包下载/入库验收，详见 `README.md`。

## 录制 PPT 演示视频建议

1. 展示上述数据链路和五个来源的角色。
2. 运行 `examples/demo.py`，指出 `synthetic: true`、四源列表、`osv_revisions: 2` 和 `soft_candidates: 1`。
3. 运行 `show`，展开 `sources` 中的来源字段、`revision_id`、`raw_path`、`raw_sha256`；用 REST 修订接口展示两个历史版本。
4. 如果在原开发机录制，可再展示 `E:\VulnAggregatorAcceptance\full.db` 的 `status` 和 `CVE-2021-44228` 四源视图，明确它是**有限真实数据验收**，不是全源全量。不要把本地数据库、官方大 ZIP 或无法读取的 GitHub 原文上传到 Git 仓库。
5. 结尾说明边界：CNNVD 已有单条真实详情 XML、两条显式 ID 批量下载及官方 1998 年度含 PAV 整包真实下载/690 条 XML 入库验收；默认先无头 API 登录并在自动滑块失败时回退人工。`cnnvd-package` 默认取当年年度整包，`--years all` 可覆盖全部年度，登录态目录使用含 PAV 包；历史三位序号 CNNVD 编号已兼容。全量 2026 年度包未在本机完整下载；OSV、NVD、GitHub 没有完成全量；E 盘 GitHub 样本中两份原始文件因本机安全软件拦截未完成原文验收，这是环境/验收限制，不是已证实的代码缺陷。U 盘已完成小样本独立设备恢复演练，但百万级容灾未验收。具体数量与备份说明见 `README.md`。

## 验证与交付

运行 `python -m unittest discover -q`。仓库只提交源码、测试、演示脚本和文档；`data/`、`raw/`、`.env` 被忽略。公开 API 无需账号，但有速率限制；可选的 `GITHUB_TOKEN`、`NVD_API_KEY` 不应提交。新增的 `backup`、`verify-backup` 和 `restore` 命令支持在异盘建立可迁移副本并演练恢复；它们不能弥补缺失或无法读取的原始文件。联网同步和本地验收范围、CNNVD 待接入条件、数据恢复注意事项详见 `README.md`。
