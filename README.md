# 多源开源漏洞数据聚合系统

课程项目：将 OSV、NVD、GitHub Advisory、CISA KEV 和 CNNVD 的来源记录与统一漏洞实体分开保存；所有自动归并都有显式标识符证据，不因标题、包名或分数相似而直接合并。

第一次使用请先按 [快速开始](GETTING_STARTED.md) 安装并完成离线自检，再按需启用在线数据源；项目架构、可复现离线演示及录屏顺序见 [PROJECT.md](PROJECT.md)。

## 环境与启动

- Python 3.11+，SQLite；无需账号即可运行离线导入、查询、API，以及 GitHub 公共 REST、OSV、NVD 和 CISA 的公开接口（公开接口有速率限制）。
- 在项目目录安装：`python -m pip install -e .`。测试可用标准库 `python -m unittest discover -v`；安装 `.[dev]` 后也可运行 `python -m pytest`。
- 全局参数 `--db`、`--raw-dir` **必须放在子命令之前**。路径相对于当前工作目录。

```powershell
python -m vuln_aggregator --db data/vulns.db --raw-dir raw init
python -m vuln_aggregator --db data/vulns.db --raw-dir raw status
python -m vuln_aggregator --db data/vulns.db --raw-dir raw ingest-file --source cnnvd --file tests/cnnvd_fixture.xml
python -m vuln_aggregator --db data/vulns.db --raw-dir raw show CVE-2025-43346
python -m vuln_aggregator --db data/vulns.db --raw-dir raw export CVE-2025-43346 --out reports/CVE-2025-43346.json
python -m vuln_aggregator --db data/vulns.db --raw-dir raw serve --host 127.0.0.1 --port 8000
```

API：`GET /health`、`GET /vulnerabilities/{identifier}`、`GET /records/{source}/{record_id}/revisions`。查询即时组装视图，不刷新数据库中的视图缓存；服务启动时仍会初始化数据库。仅在可信的本机环境启动；服务默认绑定 `127.0.0.1`，无身份认证，不应直接暴露在公网。

## 数据同步

```powershell
python -m vuln_aggregator --db data/vulns.db --raw-dir raw sync --source github
python -m vuln_aggregator --db data/vulns.db --raw-dir raw sync --source cisa
python -m vuln_aggregator --db data/vulns.db --raw-dir raw sync --source nvd
python -m vuln_aggregator --db data/vulns.db --raw-dir raw sync --source osv
python -m vuln_aggregator --db data/vulns.db --raw-dir raw schedule --poll-seconds 60
```

- 首次 OSV 同步使用官方 `all.zip`，可能下载大量数据；之后读取 `modified_id.csv`（时间戳在第一列、ID 在第二列）。如需重做全量，使用 `sync --source osv --full`。NVD `--full` 可读取全部分页，耗时较长。
- OSV 全量包以流式下载写入临时磁盘文件，网络中断后通过 HTTP Range 续传，再逐条读取 ZIP，避免将整个压缩包载入内存；运行期间需要同时容纳临时包、原始记录及数据库的磁盘空间。
- 对于耗时较长或可能跨进程重启的下载，可先用支持断点续传的工具保存官方 `all.zip`，再执行 `sync --source osv --archive <本地ZIP路径>`；这次导入按完整快照处理并在成功后推进游标，后续增量仍使用官方修改列表。不要把未下载完成的文件作为 `--archive` 输入。
- GitHub 使用无需登录的[公共全局公告 REST API](https://docs.github.com/en/rest/security-advisories/global-advisories)，通过 `updated` 时间过滤和响应头中的 `after` 游标分页；匿名全量同步在官方速率限制触发后等待重置再继续，因此可能运行数小时；可选配置 `GITHUB_TOKEN` 提高限额。NVD 使用 CVE API 2.0，`NVD_API_KEY` 可选；长时间停机后的修改时间区间按最多 119 天分段补采，全部窗口成功后才推进批次游标。
- CISA 每次对比完整 KEV 目录，并将收到的整个原始目录按 SHA-256 留存到同步批次；目录移除将创建带 `_catalog_removed` 的撤回修订，不物理删除。所有网络同步遇到解析失败/隔离记录都不推进游标；失败后下一次重试。
- 自动调度频率：NVD 2 小时、OSV/GitHub 4 小时、CISA 6 小时、CNNVD 1 天；时间游标重叠 10 分钟。从首次启动调度起每 7 天对 OSV、NVD、GitHub 进行全量一致性检查（CISA 本来就是全量），失败的全量检查会重试。调度检查点及上次成功同步记录存于数据库，重启不重置周期；调度进程仍需持续运行，停机期间的检查在重启后补做。
- 同一个 SQLite 数据库不要同时运行多个独立的 `sync` 进程；SQLite 写事务会互相争用，可能产生 `database is locked` 隔离记录。按来源串行同步，或使用单个调度进程。
- `status` 使用 SQLite 只读连接，不初始化或修改数据库；显示各来源记录数、累计隔离数、游标和最近批次。运行中的批次尚无最终抓取统计，未完成的批次不会推进游标。

### CNNVD

字段来自 CNNVD 官网《网络安全漏洞信息 XML 描述规范》，解析 `cnnvd/cnnvd_items` 中的 `cnnvd_id`、`cve_id`、描述、严重度、CVSS、PAV 和参考链接。本地导入支持官方 XML、包含 XML 的 ZIP 包，以及官方 `.tar.gz` 数据包（读取压缩包内的 `.xml` 成员）：

```powershell
python -m vuln_aggregator --db data/vulns.db --raw-dir raw ingest-file --source cnnvd --file C:\data\cnnvd.xml
$env:CNNVD_XML_PATH = "C:\data\vuln_2026_with_pav_u2.tar.gz"
python -m vuln_aggregator --db data/vulns.db --raw-dir raw sync --source cnnvd
```

#### 官方整包（默认路线）

默认使用官方年度数据包获取完整数据；它需要账号登录。命令默认选择**当年年度整包**（当前 2026，含 PAV，约 392 MB），不混入月度/日增量（它们是增量数据），保存到 `data/cnnvd-packages`。平台列表顺序当前为：当天、当月、2026 逐月、2026 整包、2025 整包、以此类推。

```powershell
python -m vuln_aggregator cnnvd-package
python -m vuln_aggregator cnnvd-package --list
python -m vuln_aggregator cnnvd-package --years 2020-2024
python -m vuln_aggregator cnnvd-package --years all
```

- 不指定年份时取当前年份（2026）年度整包；`--years` 支持 `all`、单年、范围（`2020-2024`）或逗号列表；`--year` 也可重复使用。`--out-dir` 可改目录；`--refresh` 会原子替换已有同名包，否则跳过。
- 登录后的目录接口当前返回账号可下载的**含 PAV** 包（42 个）；匿名目录是另一组不含 PAV 的包，二者的 `packageId`/文件名不同，不能混用。因此 `--list` 和下载都会先登录，再读取认证目录。
- 全部 29 个含 PAV 年度包合计约 4.2 GB。每次最多 64 个包、合计最多 8 GiB；默认间隔 1 秒、单线程。文件先写临时文件，核对平台声明的包大小后原子落盘。
- 默认无可见浏览器地通过 API 登录；只有滑块自动尝试失败（或缺少可用凭据）时才打开可见 Chrome 供本人完成，`--no-manual-fallback` 可禁止窗口回退。
- 2026-12-28 已用真实账号成功下载 1998 年度含 PAV 包（358,949 字节）；包内 690 个 XML（含三位序号的历史编号）已通过本解析器全部导入临时库。平台当前列表中的 `9bbcdf...` 是“当天”含 PAV 包（596,586 字节），也已验证 API 200 和下载文件可用。
- 下载后的 `.tar.gz` 可直接作为 `CNNVD_XML_PATH` 或 `ingest-file --source cnnvd` 输入，不需要先解压。

#### 登录方式与单条详情 XML

最简便的详情下载默认**不打开浏览器**：脚本用 `CNNVD_EMAIL`/`CNNVD_PASSWORD`（Windows 用户环境变量也支持）调用官方登录 API，在本地用 OpenCV `Canny` 边缘检测与模板匹配求解拼图滑块，再下载指定详情 XML。只有自动滑块尝试耗尽或缺少凭据时，才打开可见 Chrome，由本人在窗口中完成滑块；图片不离开本机，不下载 AntiCAP 模型，也不包含 OCR、点选或旋转识别。运行前安装可选依赖 `python -m pip install -e ".[browser]"`（含 Selenium、NumPy、OpenCV、cryptography；Selenium 用于人工回退）：

```powershell
python examples/cnnvd_browser.py 800238065 --email your-email@example.com --out data/cnnvd-live.xml
python examples/cnnvd_browser.py 800238065 --manual --out data/CNNVD-2026-27436866.xml
python -m vuln_aggregator --db data/vulns.db --raw-dir raw ingest-file --source cnnvd --file data/cnnvd-live.xml
```

- 自动尝试次数可用 `--slider-attempts` 设置（默认 3 次）；`--manual` 直接打开可见 Chrome；`--no-manual-fallback` 禁止自动打开窗口。旧的 `--auto-slider` 参数仍被接受，但自动求解已经是默认行为。
- 只调用 `vuln_aggregator.slider` 时可单独安装 `python -m pip install -e ".[slider]"`。
- 也可以正常登录后，把当前会话的 `token` 从浏览器开发者工具的本站 Local Storage 放入**当前终端**的 `CNNVD_TOKEN`（不要粘贴到聊天、命令历史或 Git），使用无浏览器的下载命令：

```powershell
$env:CNNVD_TOKEN = Read-Host -MaskInput 'CNNVD 临时会话 token'
python -m vuln_aggregator cnnvd-fetch 800238065 --out data/CNNVD-2026-27436866.xml
python -m vuln_aggregator --db data/vulns.db --raw-dir raw ingest-file --source cnnvd --file data/CNNVD-2026-27436866.xml
Remove-Item Env:CNNVD_TOKEN
```

详情下载只请求指定详情页的官方 `createdXml`，使用官网访客签名接口和已有登录令牌，下载地址必须为 CNNVD 官方 HTTPS XML 路径；验证 XML 后原子发布到不存在的新文件。网站会话过期、权限不足或格式变动时明确失败，不爬取 HTML、不枚举全站。`cnnvd-fetch` 只接收已有令牌，不处理验证码；单条详情脚本默认自动登录并在失败时回退人工。`CNNVD_XML_PATH` 未设置时调度安全跳过 CNNVD。

滑块匹配思路来自 MIT 许可的 [AntiCAP](https://github.com/81NewArk/AntiCAP)，许可与署名见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。自动/人工登录辅助仅适用于本人账号和获准的访问范围；若 CNNVD 的使用规则不允许自动化登录流程，请不要启用。

#### 显式 ID 批量详情（回退）

需要下载少量明确指定的详情 ID 时，`cnnvd-batch` 在一个登录会话内串行下载，不搜索、不枚举详情号：

```powershell
# ids.txt 每行一个 vulId，也可用逗号/空格分隔；# 开头为注释
python -m vuln_aggregator cnnvd-batch --ids-file ids.txt --out-dir data/cnnvd-batch --email your-email@example.com --limit 50
```

- ID 文件为 UTF-8 文本，最多 1 MiB；数值 ID 会去重并保持首次出现顺序。
- 每次最多 100 个唯一 ID；`--limit` 默认 50。文件超过上限时在登录前直接失败，不静默截断。
- 默认每个详情下载间隔 1 秒（`--delay` 可设为 0.5–60 秒），不并行；已有 `cnnvd-<id>.xml` 直接跳过，不覆盖。
- 一次运行只登录一次并复用会话；`CNNVD_TOKEN` 已设置时跳过登录。登录默认无浏览器；自动滑块失败后打开可见 Chrome 人工登录，可用 `--no-manual-fallback` 禁用该回退。
- 认证/权限错误立即停止；其他单条错误记录后继续，但连续 3 条失败会停止，未尝试的 ID 在结果中列出。
- 自动/人工登录需要 `.[browser]` 中的 OpenCV/NumPy/cryptography；人工回退还需要同一依赖里的 Selenium 和 Chrome。`--email`/`CNNVD_EMAIL` 与 `CNNVD_PASSWORD` 不写入日志或输出文件。不要把批量模式用于枚举或镜像整库。

2026-12-28 用真实账号验证：`cnnvd-batch` 一次登录成功下载 `800238065` 与 `800161229` 两条官方详情 XML；再次运行同一文件时两条均跳过且不再登录。当天 `python -m unittest discover -v` 通过 81 项。

## 数据与一致性

数据库开启 WAL、外键、索引，并以 `PRAGMA user_version=4` 标记当前模式版本（自动将旧版修订唯一哈希约束迁移为允许恢复旧内容的新修订，并为旧库增加候选限流表和调度检查点）。原始文件放在 `raw/<source>/`、按 SHA-256 去重；`SourceRecord` 的当前修订、历史 `SourceRecordRevision`、`SourceFetchObservation`、隔离记录和同步日志分别保留。聚合视图每个来源都包括 `revision_id`、`raw_path`、`raw_sha256` 与原始字段；不同来源的描述、CVSS、CWE 和受影响范围独立存储。

硬关联只接受当前修订中的 CVE/GHSA/OSV/CNNVD 明确标识与正式映射；OSV `upstream`/`related` 只记录当前修订的关系，历史值仍可从修订原文追溯，不作为归并依据。当前修订不再共享硬关联标识时会拆分实体并记录拆分决策；包名重叠仅生成待复核候选。候选比较要求生态和包名都相同（不区分大小写）；某一包超过 50 条当前匹配记录时跳过该包，单条记录最多产生 100 个候选，以防热门包名生成二次方数量的配对。跳过的包及原因会按修订记录在 `candidate_generation_skips` 中，可通过 `candidate-skips <source_record_id>` 查看；这意味着候选列表**不是穷尽结果**，可按包名索引人工排查，硬关联不受该限制。变更来源内容时创建新修订，同内容再次抓取只记观察记录。数据源网络响应及原始文件 I/O 错误会写入失败批次而非隔离，解析失败的单条记录进入隔离表。

原始文件采用同目录临时文件原子落盘；重新引用已有原文时核对 SHA-256，缺失或损坏即令批次失败，不默默覆盖证据。

运行 `python -m unittest discover -v` 验证核心归并、时间游标、CNNVD XML/ZIP、API 登录与批量限流、CISA 目录移除、来源字段保留和 CLI 查询。测试样本属于合成 fixture，不代表 CNNVD 官网实际数据包。

## 备份与恢复

对运行中的数据库使用 SQLite 在线快照，并复制快照引用的每份原始文件；备份目录内路径可迁移。逐份检查 SHA-256、SQLite 完整性与外键，只有全部通过才发布备份目录；缺失或被安全软件拦截的原文会导致备份失败，而不是生成伪完整副本。备份期间应避免删除原始文件，预留数据库及原文的额外空间；不要把备份上传到公开 Git 仓库。

```powershell
python -m vuln_aggregator --db data/vulns.db --raw-dir raw backup E:\VulnBackups\snapshot-001
python -m vuln_aggregator verify-backup E:\VulnBackups\snapshot-001
python -m vuln_aggregator --db D:\Recovered\vulns.db --raw-dir D:\Recovered\raw restore E:\VulnBackups\snapshot-001
```

每次备份使用**不存在的新目录**，恢复使用**不存在的数据库文件和原文目录**，不能覆盖现有数据。恢复会校验备份，再把原文路径重定位到目标目录；旧的物化查询缓存会丢弃并按需重建。如果隔离记录另行引用了外部原始路径，备份会明确失败，需先处理该依赖。应在独立磁盘上保留多代备份，并定期做真实恢复演练；当前未提供自动上传云端、加密或生产级多机一致性保障。

2026-12-14 使用 `E:\VulnAggregatorAcceptance\full.db` 与 `full-raw` 实测：在 `E:/Project/OpenSource/data/full-offvolume-backup-20261214` 建立可迁移备份，备份核验通过，包含 4983 份原文；从该备份恢复到 `E:\VulnAggregatorAcceptance\recovery-drill-20261214.db` 和 `recovery-drill-20261214-raw`，数据库 `integrity_check=ok`、无外键错误，4983 个原文路径均存在于恢复目录。这验证了软件备份和路径重定位。**但本机 C、E 分区同属物理磁盘 0**，仅跨盘符不构成设备故障容灾；要完成真正异盘验收，还需将新备份放到独立 USB/移动硬盘、另一台机器的受控共享目录或经授权的私有云存储，并在另一物理设备上核验与恢复。备份含漏洞原文，不应公开分享；可对外部设备启用系统磁盘加密，至少保留两代并定期恢复演练。

U 盘小样本演练：`F:` 是独立 USB 设备（物理磁盘 1）。仅将 `E:\VulnAggregatorAcceptance\cnnvd-official.db` 与 1 份原文备份到原本为空的 `F:\测试用\open-vuln-fusion-cnnvd-backup`，总计 280591 字节；备份校验通过。恢复到 `E:\VulnAggregatorAcceptance\usb-recovery-cnnvd-test.db` 后，`integrity_check=ok`、外键检查无错误、1 条记录及原文 SHA-256 一致。这证明小样本异设备复制与恢复可用，**不能代表百万级数据的备份容量或长期容灾策略已验收**。没有清理或覆盖 U 盘上的其他内容。

## 真实数据验收记录

2026-12-14 在本机 `data/acceptance.db`、`data/acceptance-raw/` 验证：CISA KEV 完整目录 1826 条、NVD 最近更新 39 条均成功入库且无隔离记录；另针对 `CVE-2021-44228` 从 NVD、GitHub 和 OSV 各导入一条官方记录，与 CISA 合并为一个四源聚合视图。四条原始文件的 SHA-256、SQLite `integrity_check` 与外键检查均通过；三个只读 API 端点返回正常。`python -m unittest discover -v` 已通过 42 项。这些是实际联通及有限范围验收，**不是** OSV/NVD/GitHub 全量验收。

项目所在 C 盘当时剩余约 8.6 GB 空间，OSV 官方全量 ZIP 的 HTTP `Content-Length` 约 3.36 GB，NVD API 返回约 44.6 万条记录；全量下载还会扩展原始文件和 SQLite 数据，因此没有在 C 盘上冒险执行。全量验收应选用容量足够的数据盘，并将系统临时目录（`TEMP`/`TMP`）也指向该盘，同时预留匿名 GitHub API 限流所需的运行时间。CNNVD 已有一份真实详情 XML 验收，全量包尚未验收。

获准使用 E 盘后，已将官方 OSV `all.zip` 下载并校验 ZIP 目录，路径为 `E:\VulnAggregatorAcceptance\osv-all.zip`，包含 2,701,063 个 JSON 条目、解压内容合计约 17 GB。跨整个压缩包等间距抽样 1,001 条，全部成功导入且无隔离记录，耗时约 80 秒，SQLite 文件约 34 MB、原始文件约 6.6 MB；抽样不推进 OSV 同步游标。按此样本**粗略外推**，全量数据库与原始文件可能超过 100 GB，另需保留压缩包；E 盘下载后仅余约 88 GB，因此未冒险运行 270 万条全量导入。该外推并非全量结果，需更大数据盘或缩小验收范围后继续。

早期有限验收数据曾手工在线备份至 `data/acceptance-backup/`（同盘，不能替代异盘备份）。新备份命令可选择其他磁盘，且会校验原始文件与数据库；旧备份仍需按原路径手工恢复。

### E 盘抽样验收（2026-12-14）

- `E:\VulnAggregatorAcceptance\full.db`：CISA 全目录 1826 条和 OSV 官方 ZIP 等间距样本 1001 条的同步批次成功、无隔离。另对 NVD 从全量分页开头取约 2152 条，并导入三条已在 C 盘核验过的官方 NVD、GitHub、OSV 记录；当前合计 NVD 2153、OSV 1002、GitHub 1 条。`CVE-2021-44228` 在 E 盘汇成一个包含四源的视图，三个 API 端点返回 200。
- `E:\VulnAggregatorAcceptance\github.db`：匿名 GitHub reviewed 公告分页取得 5128 条。NVD 与 GitHub 的全量遍历主动止于抽样规模，批次标记为失败而非伪称全量成功，游标均未推进；这些库的数量不能当作相应来源的完整总数。
- 抽样过程中曾有 NVD 1 条、GitHub 2 条因数据库锁冲突被记入历史隔离。三条后来离线重放均成功（结果为已有记录的观察），历史隔离审计记录仍保留。代码现将 SQLite 运行错误视作同步失败，不再当作坏数据隔离。
- 两库 `integrity_check` 为 `ok`，外键检查无异常；`full.db` 的 4983 个原始文件全部通过 SHA-256 校验。GitHub 的 5128 个原始文件中有 5126 个通过校验，另两份公告原文被本机安全软件阻止读取。重新从 GitHub 官方 API 取得的同两份公告规范化 JSON 与数据库原文 SHA-256 完全吻合，内容含 PHP 攻击示例；本机防护将原文判为 `Backdoor:PHP/Perhetshell.B!dha`。这是**本机安全软件对证据文件的拦截及验收边界，不作为项目实现缺陷**；但未经安全产品确认误报，不能断言这些内容绝对安全，也**不能声称 GitHub 原始文件已完整验收**。未关闭防护、设置目录排除项或绕过检测。
- SQLite 在线备份和可读原文 ZIP 放在 `E:\VulnAggregatorAcceptance\sample-acceptance-backup-20261214\`，`raw.zip` 的 10109 个条目通过 ZIP 自检；`manifest.json` 列出两份无法备份的文件。恢复需解压到原 E 盘目录以保持数据库中的绝对路径。该备份不包含 3.36 GB 的 OSV 官方 `all.zip`，同盘备份不具备异盘容灾能力。完整恢复 GitHub 原文前，应先由用户按安全软件提示评估这两份文件，而不是直接设置安全排除项。

CNNVD 真实详情 XML `CNNVD-2026-27436866.xml` 先通过用户提供的官网有效期内签名链接取得，又通过 Selenium 辅助登录（人工完成滑块）从官网重新下载，两次 SHA-256 均为 `db9b7e208216c21df0b83745e024e83982794d54910276eedc4d703cb1f5184b`。在 `E:\VulnAggregatorAcceptance\cnnvd-official.db` 首次导入 1 条、0 隔离，重放为 `observed` 而非新增修订，可由 `CVE-2026-142748` 查询；这只是**单条真实详情样本**，不代表全量包验收。文件保存在忽略目录 `data/`，不提交官方原文或临时签名 URL。

2026-12-28 使用本人账号完成一次真实端到端验证：脚本打开 Chrome 提交登录表单，`--auto-slider` 第 1 次拖动后任务未完成，页面刷新后第 2 次通过；登录成功后下载详情 ID `800238065`，得到 1 条记录和与上文相同的 SHA-256（`CNNVD-2026-27436866` / `CVE-2026-142748`）。验证日志和输出文件未包含账号密码或登录令牌，输出位于忽略目录 `data/cnnvd-account-test-20261228.xml`。当天 `python -m unittest discover -v` 通过 81 项。此记录只验证单条详情下载与本地滑块辅助，不代表 CNNVD 批量或全量包验收。

同日还验证了默认的无头 API 登录路径：`examples/cnnvd_browser.py ... --no-manual-fallback` 在不打开可见浏览器的情况下登录并下载同一 vulId 成功。平台此时对 `800238065` 返回“增强版”XML（SHA-256 `3385eea81516e0225fe28af95d9fff2cddc7fda4fd221b6cddb1ea90a4a2fed2`），与早期“标准版”`db9b...` 字节不同，但 CNNVD/CVE 标识一致。

同日验证了登录态官方整包下载：`cnnvd-package` 先登录，再读取当前账号可下载的含 PAV 包目录，成功下载 1998 年度含 PAV 包（358,949 字节），包内 690 个 XML 全部通过解析器入库临时库；这也验证了历史三位序号 CNNVD 编号的兼容修正。登录态列表中的 `9bbcdf...`（当天含 PAV 包，596,586 字节）也已完成 API 与文件下载验证。

