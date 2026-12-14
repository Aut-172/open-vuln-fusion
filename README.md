# 多源开源漏洞数据聚合系统

课程项目：将 OSV、NVD、GitHub Advisory、CISA KEV 和 CNNVD 的来源记录与统一漏洞实体分开保存；所有自动归并都有显式标识符证据，不因标题、包名或分数相似而直接合并。

## 环境与启动

- Python 3.11+，SQLite；无需账号即可运行离线导入、查询、API，以及 GitHub 公共 REST、OSV、NVD 和 CISA 的公开接口（公开接口有速率限制）。
- 在项目目录安装：`python -m pip install -e .`。测试可用标准库 `python -m unittest discover -v`；安装 `.[dev]` 后也可运行 `python -m pytest`。
- 全局参数 `--db`、`--raw-dir` **必须放在子命令之前**。路径相对于当前工作目录。

```powershell
python -m vuln_aggregator --db data/vulns.db --raw-dir raw init
python -m vuln_aggregator --db data/vulns.db --raw-dir raw ingest-file --source cnnvd --file tests/cnnvd_fixture.xml
python -m vuln_aggregator --db data/vulns.db --raw-dir raw show CVE-2025-43346
python -m vuln_aggregator --db data/vulns.db --raw-dir raw export CVE-2025-43346 --out reports/CVE-2025-43346.json
python -m vuln_aggregator --db data/vulns.db --raw-dir raw serve --host 127.0.0.1 --port 8000
```

API：`GET /health`、`GET /vulnerabilities/{identifier}`、`GET /records/{source}/{record_id}/revisions`。仅在可信的本机环境启动；服务默认绑定 `127.0.0.1`，无身份认证，不应直接暴露在公网。

## 数据同步

```powershell
python -m vuln_aggregator --db data/vulns.db --raw-dir raw sync --source github
python -m vuln_aggregator --db data/vulns.db --raw-dir raw sync --source cisa
python -m vuln_aggregator --db data/vulns.db --raw-dir raw sync --source nvd
python -m vuln_aggregator --db data/vulns.db --raw-dir raw sync --source osv
python -m vuln_aggregator --db data/vulns.db --raw-dir raw schedule --poll-seconds 60
```

- 首次 OSV 同步使用官方 `all.zip`，可能下载大量数据；之后读取 `modified_id.csv`（时间戳在第一列、ID 在第二列）。如需重做全量，使用 `sync --source osv --full`。NVD `--full` 可读取全部分页，耗时较长。
- GitHub 使用无需登录的[公共全局公告 REST API](https://docs.github.com/en/rest/security-advisories/global-advisories)，通过 `updated` 时间过滤和响应头中的 `after` 游标分页；匿名全量同步在官方速率限制触发后等待重置再继续，因此可能运行数小时；可选配置 `GITHUB_TOKEN` 提高限额。NVD 使用 CVE API 2.0，`NVD_API_KEY` 可选。
- CISA 每次对比完整 KEV 目录，并将收到的整个原始目录按 SHA-256 留存到同步批次；目录移除将创建带 `_catalog_removed` 的撤回修订，不物理删除。所有网络同步遇到解析失败/隔离记录都不推进游标；失败后下一次重试。
- 自动调度频率：NVD 2 小时、OSV/GitHub 4 小时、CISA 6 小时、CNNVD 1 天；时间游标重叠 10 分钟。进程持续运行满 7 天后会对 OSV、NVD、GitHub 进行每周全量一致性检查（CISA 本来就是全量），失败的全量检查会重试。调度进程需持续运行；进程重启后由数据库游标继续增量同步，内存中的上次全量检查时间会重置。

### CNNVD

字段来自 CNNVD 官网《网络安全漏洞信息 XML 描述规范》，解析 `cnnvd/cnnvd_items` 中的 `cnnvd_id`、`cve_id`、描述、严重度、CVSS、PAV 和参考链接。支持官方 XML 文件或包含 XML 文件的 ZIP 包：

```powershell
python -m vuln_aggregator --db data/vulns.db --raw-dir raw ingest-file --source cnnvd --file C:\data\cnnvd.xml
$env:CNNVD_XML_PATH = "C:\data\cnnvd-package.zip"
python -m vuln_aggregator --db data/vulns.db --raw-dir raw sync --source cnnvd
```

CNNVD 官网[数据下载页](https://www.cnnvd.org.cn/frontend/dataDownLoad)展示公开数据包，但 2026-12-14 实测访客签名成功、包列表仍返回站点业务错误 `code=5000`，因此**没有**假装在线包下载已可用，也不抓取网页 HTML 或绕过权限。下载官方 XML/ZIP 后可离线导入；若站点后来要求注册，再申请账号。`CNNVD_XML_PATH` 未设置时调度安全跳过 CNNVD。

## 数据与一致性

数据库开启 WAL、外键、索引，并以 `PRAGMA user_version=2` 标记当前模式版本（自动将旧版修订唯一哈希约束迁移为允许恢复旧内容的新修订）。原始文件放在 `raw/<source>/`、按 SHA-256 去重；`SourceRecord` 的当前修订、历史 `SourceRecordRevision`、`SourceFetchObservation`、隔离记录和同步日志分别保留。聚合视图每个来源都包括 `revision_id`、`raw_path`、`raw_sha256` 与原始字段；不同来源的描述、CVSS、CWE 和受影响范围独立存储。

硬关联只接受当前修订中的 CVE/GHSA/OSV/CNNVD 明确标识与正式映射；OSV `upstream`/`related` 只记录关系。当前修订不再共享硬关联标识时会拆分实体并记录拆分决策；包名重叠仅生成待复核候选。变更来源内容时创建新修订，同内容再次抓取只记观察记录。数据源网络响应和运行时错误会写入失败批次，解析失败的单条记录进入隔离表。

运行 `python -m unittest discover -v` 验证核心归并、时间游标、CNNVD XML/ZIP、CISA 目录移除、来源字段保留和 CLI 查询。测试样本属于合成 fixture，不代表 CNNVD 官网实际数据包。

