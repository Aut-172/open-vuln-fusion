# 从零开始使用

本指南先在本机运行**不依赖账号和网络**的演示，再逐项启用公开数据源。CNNVD 在线获取须有本人注册的官网账号，并在可见 Chrome 中完成登录滑块（默认人工，也可显式启用脚本的本地缺口定位）；少量显式 ID 也可使用 API 登录后批量下载详情 XML。整包下载需要账号已实名认证；没有账号也可导入**自行从官网下载**的 XML/ZIP 文件。网站的登录规则、公开接口和下载许可可能变化，无法承诺任意时间、任意网络环境都能自动取得全部数据。

## 1. 准备环境

| 功能 | 前置条件 |
| --- | --- |
| 离线演示、数据库、命令行、API、测试、备份 | Python 3.11 或更新版本、可写磁盘空间；SQLite 随 Python 标准库提供 |
| OSV、NVD、GitHub Advisory、CISA KEV 在线同步 | 可访问对应官方 HTTPS 服务；GitHub/NVD 密钥可选，公开接口有速率限制 |
| CNNVD 官网详情 XML 辅助下载 | CNNVD 本人账号、可访问官网、图形桌面、Google Chrome；默认人工完成滑块，可选 `--auto-slider` 本地定位缺口；额外安装项目的 `[browser]` 依赖（含 NumPy、OpenCV、cryptography）；ChromeDriver 由 Selenium Manager 在首次运行时获取，可能需要联网 |
| CNNVD 批量详情下载 | 本人账号、显式 ID 文件；安装 `.[browser]` 以使用 API 登录所需的 OpenCV/NumPy/cryptography；`CNNVD_TOKEN` 已设置时可跳过登录；整包下载仍需账号实名认证 |
| CNNVD 本地 XML/ZIP 导入 | 官方下载的 XML/ZIP 文件；无需 Chrome、Selenium 或 CNNVD 登录脚本 |
| 异设备备份 | 足够空间的独立磁盘/U 盘或受控异机目录；仅不同盘符不一定是不同设备 |

项目的 Python 依赖由 `pyproject.toml` 管理：基础安装包含 `httpx`、`pydantic`，浏览器辅助与 API 登录另需 `selenium`、`numpy`、`opencv-python-headless` 与 `cryptography`；测试使用标准库 `unittest`，`pytest` 是可选开发依赖。不需要单独安装 SQLite 服务器、数据库账号或 Docker。运行以下命令前，将终端切换到仓库根目录；命令中的目录为示例，可按自身路径调整。

**Windows PowerShell**：安装 Python 和 Git 后，在终端中执行：

```powershell
git clone https://github.com/Aut-172/open-vuln-fusion.git
cd open-vuln-fusion
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[browser]"
.\.venv\Scripts\python.exe -m unittest discover -q
```

后续在同一终端用 `.\.venv\Scripts\python.exe` 代替本指南中的 `python`；不必修改 PowerShell 脚本执行策略，也不必激活虚拟环境。如果只用离线功能，可以把安装命令改为 `-e .`，跳过 Selenium、NumPy、OpenCV 与 cryptography。

**macOS/Linux**：安装 Python 3.11+、Git；需要浏览器辅助下载时另装 Google Chrome，然后执行：

```sh
git clone https://github.com/Aut-172/open-vuln-fusion.git
cd open-vuln-fusion
python3 --version
python3 -m venv .venv
./.venv/bin/python -m pip install -e '.[browser]'
./.venv/bin/python -m unittest discover -q
```

后续用 `./.venv/bin/python` 代替下文的 `python`。macOS/Linux 的 GUI 登录路径尚未在本项目环境实测；没有桌面或浏览器时可走官方文件离线导入。Python 的 `venv` 或 `pip` 缺失时按操作系统的 Python 安装说明补齐，再重新运行安装步骤。

## 2. 离线自检与查询

下面命令只产生被 `.gitignore` 排除的 `data/`、`reports/` 示例文件；演示漏洞是合成数据，不是官网真实样本。

```powershell
python examples/demo.py --db data/demo.db --raw-dir data/demo-raw
python -m vuln_aggregator --db data/demo.db --raw-dir data/demo-raw status
python -m vuln_aggregator --db data/demo.db --raw-dir data/demo-raw show CVE-2099-12345
python -m vuln_aggregator --db data/demo.db --raw-dir data/demo-raw export CVE-2099-12345 --out reports/demo.json
python -m vuln_aggregator --db data/demo.db --raw-dir data/demo-raw serve
```

在另一个终端访问 `http://127.0.0.1:8000/health` 或 `http://127.0.0.1:8000/vulnerabilities/CVE-2099-12345`。停止服务按 `Ctrl+C`。API 只绑定本机，**没有身份认证，不要直接暴露到公网**。命令的 `--db`、`--raw-dir` 放在子命令之前；以上命令对当前工作目录的路径有依赖。

## 3. 获取真实数据

建议先用 CISA 做一个较小的联网验收：

```powershell
python -m vuln_aggregator --db data/live.db --raw-dir data/live-raw sync --source cisa
python -m vuln_aggregator --db data/live.db --raw-dir data/live-raw status
```

同一个数据库可依次运行 `sync --source nvd`、`sync --source github`、`sync --source osv`；**不要并发运行多个同步进程**。首次 OSV 使用官方全量 ZIP，可能需要数 GB 下载及更多解压、数据库空间；NVD/GitHub 首次遍历也可能很久，空间不足不要启动全量作业。按实际空间选用数据盘，长时间网络同步前先阅读 [README 数据同步](README.md#数据同步)。GitHub 的 `GITHUB_TOKEN` 和 NVD 的 `NVD_API_KEY` 可选，不能提交到 Git。任何来源的批次失败不代表游标已推进；用 `status` 核查。

**CNNVD：登录后下载单条详情 XML（Windows PowerShell）**。先确认本人账号能正常访问官网，并从官网详情页 URL 中找 `vulId`，例如 `800238065`。运行：

```powershell
python examples/cnnvd_browser.py 800238065 --out data/cnnvd-800238065.xml
```

脚本会打开新的 Chrome 临时配置。你可在窗口内自行输入账号、密码并完成滑块。若需脚本只填登录表单而由你完成滑块，可先在**当前终端**设置账号和密码（以下仅用于 PowerShell 7+；密码不会打印，勿在共享机器上长期留存）：

```powershell
$env:CNNVD_EMAIL = 'your-email@example.com'
$env:CNNVD_PASSWORD = Read-Host -MaskInput 'CNNVD 密码'
python examples/cnnvd_browser.py 800238065 --out data/cnnvd-800238065.xml
Remove-Item Env:CNNVD_PASSWORD
Remove-Item Env:CNNVD_EMAIL
```

若 CNNVD 的使用规则允许，并希望脚本辅助完成滑块，可显式加 `--auto-slider`：

```powershell
python examples/cnnvd_browser.py 800238065 --out data/cnnvd-800238065.xml --auto-slider
```

该模式只读取当前页面上的两张滑块图片，用本地 OpenCV 的 `Canny` 边缘检测与模板匹配定位缺口，再拖动滑块；图片不离开本机，不下载 AntiCAP 模型，也不包含 OCR、点选或旋转识别。默认仍关闭；`--slider-attempts` 可限制自动尝试次数（默认 3 次）。登录表单定位已改用稳定的 CSS 类名，不再依赖中文字符串；官网改版时仍需检查选择器。滑块匹配思路来自 MIT 许可的 [AntiCAP](https://github.com/81NewArk/AntiCAP)，许可与署名见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

等待上限默认 300 秒，可用 `--timeout 600` 延长。脚本只下载**指定详情 ID**，默认不自动处理滑块，指定 `--auto-slider` 后仅尝试本机缺口定位；两种模式都不遍历全站。输出 XML 成功后，再明确导入：

```powershell
python -m vuln_aggregator --db data/live.db --raw-dir data/live-raw ingest-file --source cnnvd --file data/cnnvd-800238065.xml
python -m vuln_aggregator --db data/live.db --raw-dir data/live-raw show CVE-2026-142748
```

`CVE-2026-142748` 只对应上述实测样本；其他详情请用 XML 内的实际 CVE/CNNVD 标识查询。重复下载应换一个**尚不存在的** `--out` 文件名；脚本不覆盖已有文件。没有 GUI、Selenium 或账号时，用户可在官网合法下载 XML/ZIP 后运行 `ingest-file --source cnnvd --file <路径>`；批量 XML/ZIP 也可设置 `CNNVD_XML_PATH` 后运行 `sync --source cnnvd`。本项目已验证单条及两条批量详情 XML，**尚未验证 CNNVD 全量包导入**。

CNNVD 数据下载页当前公开列出 42 个官方包（年度、月度和日增量，文件为 `.tar.gz`）。但整包下载接口要求账号完成实名认证；2026-12-28 实测未实名账号会收到“请先实名认证后再进行下载”的拒绝。本项目不绕过实名认证要求；已实名账号可下载整包后解压，再按 XML/ZIP 导入。

对于少量明确指定的详情 ID，可使用一次 API 登录串行批量下载：

```powershell
# ids.txt：每行一个 vulId；也可用逗号/空格分隔
python -m vuln_aggregator cnnvd-batch --ids-file ids.txt --out-dir data/cnnvd-batch --email your-email@example.com --limit 50
```

批量模式默认最多 50 个唯一 ID（可设为 1–100），ID 文件超过上限会在登录前失败；默认每个详情间隔 1 秒（可设 0.5–60 秒）、单线程、一个登录会话、已有文件跳过不覆盖。认证错误立即停止，连续 3 条失败也会停止并报告未尝试的 ID。它使用本机滑块匹配完成 API 登录，不搜索、不枚举详情号；需要 `.[browser]` 和 `CNNVD_EMAIL`/`CNNVD_PASSWORD`，若已设置 `CNNVD_TOKEN` 则跳过登录。更多细节和真实账号验收记录见 [README.md](README.md)。

需要持续更新时可用 `python -m vuln_aggregator --db data/live.db --raw-dir data/live-raw schedule`，但首次启动可能触发 OSV 大包同步，建议先确认磁盘空间并使用独立数据盘。`status` 可查看每个来源的记录数、隔离数及游标；`candidates <source_record_id>` 和 `candidate-skips <source_record_id>` 可查看包名软候选和限流跳过原因，`source_record_id` 来自导入输出。`GET /records/{source}/{record_id}/revisions` 可查看某条来源记录的修订历史。软候选不会自动合并；这些接口与维护操作详见 [README.md](README.md)。

## 4. 备份、恢复和常见问题

用 `backup <新目录>` 创建可迁移备份，`verify-backup <目录>` 验证，`restore <目录>` 恢复到**不存在的新数据库及原文目录**。例如：

```powershell
python -m vuln_aggregator --db data/live.db --raw-dir data/live-raw backup F:\测试用\open-vuln-fusion-backup-001
python -m vuln_aggregator verify-backup F:\测试用\open-vuln-fusion-backup-001
python -m vuln_aggregator --db data/recovered.db --raw-dir data/recovered-raw restore F:\测试用\open-vuln-fusion-backup-001
```

`F:` 仅为示例，先确认 U 盘盘符、空间和目标目录不存在；大库备份可能远超普通 U 盘容量。备份不包含账号密码，但包含原始漏洞数据，不要上传到公开 Git 仓库；必要时对外部存储加密。

- `ModuleNotFoundError`：确认用的是已安装项目的虚拟环境 Python；浏览器功能另需 `.[browser]`。
- `ChromeDriver` 与 Chrome 版本不匹配：脚本让 Selenium Manager 忽略 PATH 中的旧驱动，首次获取匹配驱动仍需网络；检查 Chrome 安装、网络和权限。
- CNNVD 登录窗口未出现或超时：检查图形桌面、Chrome 与网站可达性；在窗口中手动登录，必要时提高 `--timeout`。官网改版可能需要更新 CSS 选择器。
- `--auto-slider` 提示缺少依赖或定位失败：先确认已安装 `.[browser]`；页面刷新后会自动重试，达到 `--slider-attempts` 后可在窗口内手动完成滑块。滑块不显示或图片结构改变时，去掉该参数使用默认人工模式。
- `cnnvd-batch` 登录失败或提示缺少依赖：确认 `--email`/`CNNVD_EMAIL`、`CNNVD_PASSWORD` 和 `.[browser]`；已有 `CNNVD_TOKEN` 过期时先清除该环境变量再让命令重新登录。整包实名认证与详情下载权限是两件事，不能相互替代。
- CNNVD 返回 `Access denied`、`code=5101`/`5000`：检查账号状态、滑块是否成功、网站权限或服务状态；不应绕过网站控制。可使用官网正常提供的 XML/ZIP 离线导入。
- XML 导入被隔离：先核对是否下载了官方 XML、格式是否符合当前解析器，并查看 `status`；保留原文件排查，不把合成 fixture 当真实数据。
- `FileExistsError`：下载、备份和恢复都要求新目标路径；不要在同名文件上覆盖。
- 磁盘空间或 Windows Defender 拦截：先核对剩余容量和防护提示；不要为运行项目关闭防护或设置宽泛目录排除项。

技术架构、数据来源和录屏建议见 [PROJECT.md](PROJECT.md)，接口和验收范围见 [README.md](README.md)。
