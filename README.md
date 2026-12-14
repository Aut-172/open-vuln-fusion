# 多源开源漏洞数据聚合系统

本项目面向课程实践，保存 OSV、NVD、GitHub Advisory、CISA KEV 与 CNNVD 的来源记录、历史修订和可追溯聚合视图。

## 当前能力

- SQLite 数据库，启用 WAL、外键和关键索引。
- 原始 JSON/XML 快照按 SHA-256 保存到 `raw/`，数据库只保存路径和元数据。
- 同一来源记录内容不变时幂等，内容变化时创建不可变修订。
- 同步批次、游标、失败回滚和隔离记录。
- OSV、NVD、GitHub Advisory、CISA KEV 连接器；CNNVD 按官方 XML 描述规范解析 XML 和 ZIP 快照。
- 硬关联、OSV `aliases`、`upstream`/`related` 关系、软候选和来源字段溯源。
- 只读 JSON API 和 JSON 导出，不要求额外 Web 框架。
- 内置调度循环：NVD 2 小时、OSV/GitHub 4 小时、CISA 6 小时、CNNVD 每天；CNNVD 使用 `CNNVD_XML_PATH` 指向官方 XML/ZIP 快照。
- CLI 示例：

```powershell
python -m vuln_aggregator init --db data/vulns.db --raw-dir raw
python -m vuln_aggregator ingest-file --db data/vulns.db --raw-dir raw --source osv --file samples/osv.json
python -m vuln_aggregator ingest-file --db data/vulns.db --raw-dir raw --source cnnvd --file tests/cnnvd_fixture.xml
$env:CNNVD_XML_PATH = "C:\data\cnnvd-package.zip"
python -m vuln_aggregator sync --db data/vulns.db --raw-dir raw --source cnnvd
python -m vuln_aggregator show --db data/vulns.db --raw-dir raw CVE-2024-0001
python -m vuln_aggregator export --db data/vulns.db --raw-dir raw CVE-2024-0001 --out reports/CVE-2024-0001.json
python -m vuln_aggregator serve --db data/vulns.db --raw-dir raw
python -m vuln_aggregator schedule --db data/vulns.db --raw-dir raw --poll-seconds 60
```

API 端点：`GET /health`、`GET /vulnerabilities/{identifier}`、`GET /records/{source}/{record_id}/revisions`。

## 设计约束

来源描述、严重度、CWE、受影响范围和修复版本不会互相覆盖。自动归并只使用明确标识或来源声明的硬证据；包名、版本范围、标题和描述只生成候选，不自动归并。

