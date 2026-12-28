# recon-tui

**授权 Web 信息侦察编排与证据聚合工具（Qt 6 / PySide6 桌面 GUI）**。用于在已获授权的安全测试中收集目标 Web 资产的公开信息与主动探测证据，并把各来源输出解析、去重、脱敏、聚合为可筛选的 Finding 与 Markdown 报告。

> **仅限授权测试。** 在“快速开始”输入 URL 并确认，即视为你确认拥有该目标的测试授权；界面不再要求勾选 `authorized` 或填写授权编号。引擎内部的授权门禁仍保留作防御性校验；范围、速率、预算与仅 GET/HEAD 等限制不变。本工具不是漏洞扫描器：不发送漏洞 payload，不做 XSS/SQLi/命令注入探测，不做暴力破解、规避检测或漏洞利用。

> **内置 dirsearch**：`requirements.txt` 已包含 `dirsearch==0.4.3.post1` 与 `setuptools<81`；
> 源码/Flatpak 运行时通过 `recon_tui/bundle/dirsearch/dirsearch` 启动脚本调用；
> 使用 `scripts/build.sh` 做 PyInstaller 打包时会构建单文件 dirsearch 并嵌入 `bundle/dirsearch/`。
> 统一工具箱 `ClaudToolbox` 会安装这些依赖并把 venv `bin` 加入子进程 `PATH`。

## 功能概览

三栏工作区（左：目标/阶段/被拒绝请求；中：发现/域名/服务/路径/技术备注/错误页；右：详情/原始输出/日志/报告）+ 顶部状态条 + 底部状态栏：

- **左栏（目标与范围 / 阶段控制 / 被拒绝请求）**
  - 快速开始：粘贴单个 URL 后按回车或点击“直接开始”，自动创建目标并依次运行 `active → fingerprint → js_analysis → notes`。
  - 手动设置：目标名称、主域名、URL 列表、`in_scope`、`out_of_scope`；提交即自动确认授权。
  - 速率与预算：`max_rps`、`per_host_rps`、`max_total_requests`、`max_concurrency`、`request_timeout`、`max_depth`、`user_agent`。
  - 每个阶段的启用/禁用开关与运行按钮；手动运行阶段弹出确认框，显示阶段、目标范围、预计请求数与当前预算。快速开始四阶段不弹阶段确认。
  - 目录发现工具选择器：`dirsearch`（默认）/ `ffuf`（可选）/ 内置降级模式；`dirsearch` 不可用时显式显示提示和“切换到内置降级”按钮，不静默降级。
  - 增强模式与外部适配器开关、敏感文件探测复选框（默认关闭，勾选后阶段内仍需确认）、中止按钮。
  - `blocked_requests` 列表：范围校验拒绝的 URL/DNS 主机与原因。
- **中栏（发现总览 / 域名与 DNS / 存活服务 / 路径与端点 / 技术与备注 / 错误页泄露）**
  - 总览 DataTable 支持按类别、来源、置信度、严重度过滤与全文搜索；选中行显示 detail / evidence / reproduce_cmd。
  - 域名与 DNS 展示 CT 日志、证书 SAN、字典枚举、外部工具来源，以及泛解析提示、接管线索。
  - 路径与端点展示目录发现、JS 端点、robots、sitemap、Wayback URL。
  - 技术与备注：技术栈/WAF、JS 密钥（默认脱敏）、页面备注、敏感模式三个子视图；敏感值“查看完整”必须二次确认。
  - 错误页泄露按错误类型聚合，仅显示匹配片段，不显示完整错误页。
- **右栏（发现详情 / 原始输出 / 运行日志 / 报告预览）**
  - 原始输出只读 TextArea，支持查找；`Set-Cookie` 值、cookie 值、密钥值在入库前脱敏。
  - 运行日志包含阶段执行、超时、预算暂停、降级提示与解析失败。
  - Markdown 报告预览、复制、脱敏导出、完整导出（二次确认）；导出路径由用户确认后写入。
- **顶部两行**
  - 目标、范围摘要、当前阶段、实时速率与已用/上限预算、备注提取统计。
  - `passive → dns_enum → active → fingerprint → directory → js_analysis → notes → port_scan` 进度条与已完成标记；目录发现阶段标注当前工具；降级模式有醒目标识。
- **底部状态栏**：当前阶段、选中项、速率与预算、blocked 数量、运行耗时与最近操作反馈。

## 阶段与内置模块

阶段按顺序执行，但每个阶段可单独启用/运行；前一阶段的结果会进入共享产物供后续阶段使用。

| 阶段 | 内置模块 | 确认方式 | 主要输出 |
| --- | --- | --- | --- |
| `passive` | `crtsh`、`wayback`、`whois_lookup`、`ptr_lookup`、Dork 骨架 | 手动运行有阶段确认 | `domain`、`url`、`whois`、`dns_record` |
| `dns_enum` | `dns_records`、子域名字典枚举、泛解析检测、接管线索 | 手动运行有阶段确认 | `dns_record`、`domain` |
| `active` | `http_probe`、`tls_cert`、`robots`、`sitemap`、`manifest` | 快速开始自动运行；手动运行有确认 | `http_service`、`tls_cert`、`domain`（SAN）、`path`、`url`、`robots` |
| `fingerprint` | `tech`、`waf` | 快速开始自动运行；手动运行有确认 | `technology`、`waf` |
| `directory` | `dirsearch`（默认）/ `ffuf`（显式）/ `builtin_dir_enum`（显式降级） | 手动运行有阶段确认；外部命令二次确认 | `path` |
| `js_analysis` | 同源 JS 收集、端点提取、密钥模式匹配、Source Map 检测 | 快速开始自动运行；手动运行有确认 | `js_endpoint`、`js_secret` |
| `notes` | HTML/JS 注释、元信息、隐藏字段、data/aria 属性、内联配置、响应头备注、错误页泄露、敏感模式匹配、聚合器；可选敏感文件探测 | 快速开始自动运行；敏感文件探测额外确认 | 备注类类别、`sensitive_pattern`、`error_leak`、`sensitive_file` |
| `port_scan` | 内置 TCP connect 端口发现（精简端口集） | 手动运行有阶段确认 | `port` |

### 被动模块

- 只查询第三方公开数据源：`crt.sh`、`web.archive.org`、WHOIS（IANA 转介，纯 Python socket）、公共 DNS PTR；不直接请求目标。
- crt.sh 提取的域名 `category=domain, source_stage=passive, confidence=high`，标注“来自 CT 日志”。
- Wayback CDX 结果 `category=url, confidence=medium`，最多 1000 条。
- 搜索引擎 Dork 仅展示与复制骨架，不自动调用搜索引擎。

### DNS 枚举

- 记录类型：A、AAAA、CNAME、MX、NS、TXT、SOA、CAA；每条记录生成 `dns_record`，置信度 `high`。
- 内置子域字典 `rules/subdomains_top5000.txt`（SecLists 5000 条），可由配置替换。
- 先做随机子域泛解析检测；命中时日志提示“目标存在泛解析”，字典命中的 `domain` Finding 降级为 `low`。
- 字典候选查询前经过 `ScopeChecker`：范围外候选不会发起 DNS 查询，直接记入 `blocked_requests`，不生成 Finding。
- CNAME 指向已知服务（S3、Heroku、GitHub Pages 等）时生成 `domain` 接管线索，`confidence=low`，标注“未自动访问”，`severity=low`。
- DNS 查询并发上限 20，受 `RateLimiter` 与预算控制；随机子域命中会限制候选总数在默认预算内。

### 主动探测

- `http_probe`：先 HEAD，必要时 GET；跟随重定向最多 5 跳，**每一跳都通过 ScopeChecker**。重定向目标越界时不跟随，记录 `blocked_requests`，并生成带“重定向目标超出范围”的 `http_service` Finding。采集状态码、最终 URL、标题、Server、X-Powered-By、Content-Type、Content-Length、Location、完整响应头与 Set-Cookie 属性（不保存值）。
- `tls_cert`：用 `cryptography` 解析 Subject、Issuer、SAN DNS/IP、有效期、序列号、签名算法、自签名、链完整性、SHA256、TLS 版本/套件。SAN 中与主域匹配且位于范围内的域名作为 `domain` Finding（`confidence=high`，“来自证书 SAN”）。证书 30 天内到期、域名不匹配、自签名或链不完整会在详情中标出并调整严重度。
- `robots`：每个 Disallow 生成 `path`（`confidence=high`，来源 robots.txt）；异常 robots（HTML 内容、无指令、访问受限）生成观察项。Sitemap 线索交给 `sitemap`。
- `sitemap`：最多向下取一层子 sitemap（不递归）；`loc` URL 去重后生成 `url` Finding；解析前拒绝含 DTD/ENTITY 的 XML。
- `manifest`：主动阶段下载同源 manifest，交由 `notes.meta_extractor` 静态提取 name/description/start_url。

### 技术指纹与 WAF

- Wappalyzer 风格规则 `rules/technologies.yaml`：支持 headers、cookies、scripts、html、meta、url、js（仅静态内联文本）信号。
- 多个信号或强信号（header/cookie/script-src/meta generator）→ `high`；单个弱信号（html 等）→ `low`。
- WAF 规则 `rules/waf_signatures.yaml` 仅做存在性识别；Finding `severity=low`，详情写明“WAF 存在，本工具不做绕过”。
- **不执行任何 JavaScript。**

### JS 分析（纯静态）

- 只下载同源脚本；最多 50 个文件，单文件读取上限 2 MB；不保存完整 JS 到原始输出或会话。
- 端点提取：`fetch()`、`axios`、XHR `open`、`WebSocket`、`$.ajax`、`url`/`pathname` 赋值、API 基址、业务路径字符串；去重后生成 `js_endpoint`，不请求这些端点。
- 密钥模式：AWS Access Key、AWS Secret、GCP Service Account、Google API Key、Slack/GitHub/Stripe/SendGrid/Twilio token、JWT、私钥块、数据库连接串、OAuth client secret、硬编码密码、通用 API key/secret、Bearer token、URL 内嵌凭据。
- 命中生成 `js_secret`（`severity=high`），详情中的值脱敏为前 4 后 4（或规则指定格式）；完整值仅保存在进程内存 `Finding.full_value`，不落盘、不进入默认报告。**仅匹配，不验证有效性。**
- 检测 `sourceMappingURL` 时生成 `js_endpoint` 提示，**不下载 .map 文件**。
- 调试残留（TODO/FIXME/HACK/DEBUG、`console.log` 等）在 `notes` 阶段提取并聚合。

### 页面备注与有用信息（`notes`）

`notes` 默认**不新增请求**，只消费 `active` / `js_analysis` 阶段已下载的 HTML、JS、内联脚本、响应头、robots/sitemap/manifest，以及已获得的错误页响应。唯一例外是显式开启的敏感文件探测。

- HTML 注释、JS 注释、dev marker、`console.*` 调试残留。
- meta/link/title/h1/base/xmlns、表单 action/method、脚本引用、Web App Manifest。
- hidden input 字段：值只展示摘要；含 token/csrf/secret 等语义时脱敏，完整值需二次确认。
- `data-*` 与业务语义 `aria-*` 属性；键名含 api/url/token/id/role 等时 `confidence=medium`，其余 `low`。
- 内联配置：`window.__CONFIG__`/`window.config`、`var API_BASE`/`const BASE_URL` 等、`process.env.*` 字面量/回退值、硬编码 URL（排除常见 CDN/字体库）、硬编码路径（与 4.6 端点提取结果去重）、调试开关（`debug: true`、`DEV_MODE = true`、`isProduction = false` 等）。
- 响应头备注：X-* 自定义头、Via/X-Cache/X-Served-By/X-Backend/X-Request-ID 等架构线索、含版本号的 Server、框架版本头、调试头、CSP report-uri/report-to/nonce 存在性、CORS、HSTS。**Set-Cookie 只记录名称与属性，不保存值。**
- 错误页泄露：仅分析已返回的 4xx/5xx 响应体前 8 KB；识别栈追踪、SQL 错误、框架调试页、路径泄露、内部主机/IP、数据库线索；仅保存脱敏后的匹配片段，不保存完整错误页，不主动触发错误。
- 敏感模式统一匹配：密钥、邮箱、内部域名、内网 IP、手机号、身份证号形态、JWT、私钥块、数据库连接串、内网路径、云凭据等。默认脱敏：
  - 邮箱：本地部分保留前 2 字符，例如 `ad****@corp.internal`；
  - 手机号：中间 4 位 `****`；
  - 身份证形态：中间 8 位 `********`；
  - 云凭据：前 4 后 4；
  - JWT：仅保留 `alg` 与掩码；
  - 私钥块：仅记录出现，不保存内容；
  - 数据库连接串：保留协议与主机，凭据掩码；
  - 内网 IP/域名/路径：保留原值（用于防御性核查）。
- 聚合器：同一模式/同一备注内容跨来源合并，`Finding.occurrences` 记录出现次数，`detail` 尾部 `[聚合]` 列出出现次数、来源模块与位置。HTML 与 JS 中相同的 TODO 会合并为一条。
- 敏感文件探测（`sensitive_file`）：用户显式勾选并二次确认后，逐个 HEAD（不可用时 GET 且不读取响应体）探测 `rules/sensitive_files.yaml` 精简列表；命中 200 只记录存在性、严重度和路径，不下载/不解析内容；`.env`、`.git/HEAD` 绝不读取目录内容或继续探测 `.git/objects`。

## 安全与范围硬约束

1. **授权确认（简化交互）**
   - 界面不再要求勾选 `authorized` 或填写授权编号；提交 URL、手动添加目标、恢复会话都会自动确认授权。加载旧会话中的未授权目标也会自动转换。
   - 引擎内部仍保留 `authorized` 门禁作为防御性校验；直接调用引擎时未授权目标仍会被拒绝。
   - 快速开始自动运行四个内置 Web 阶段并跳过阶段确认；手动点击阶段仍显示范围、预计请求数与预算确认。外部工具命令、敏感文件探测、完整敏感值查看、完整报告导出仍各自确认。
2. **范围校验**
   - `ScopeChecker` 支持域名、`*.域名`、CIDR、URL 前缀；`out_of_scope` 优先于 `in_scope`。
   - 裸域名 `example.com` 只匹配该主机；子域需要 `*.example.com`。
   - 所有请求（包括重定向后的每一跳）都通过 `ScopeChecker.check()`；拒绝项记录到 `blocked_requests`，并出现在左栏“被拒绝请求”。
   - `dirsearch`/`ffuf` 的 `-u` 目标 URL 在构造命令前校验；解析结果 URL 再次校验；外部增强工具结果若越界则不生成 Finding。
3. **速率与预算**
   - `RateLimiter`：全局 + 按主机令牌桶，支持并发信号量（DNS 上限 20）、取消事件、最近速率统计；超预算抛 `BudgetExceeded`。
   - `max_total_requests` 默认为 `0`，表示**不限制请求总数**（不再有 10000 上限）；填写正整数时才启用请求预算与超限暂停/追加流程。
   - 外部工具：`--max-rate` / `-rate` 来自 `min(per_host_rps, max_rps)`；线程/并发来自 `max_concurrency`。
   - `dirsearch` 调用前按字典有效行数预扣 `RequestBudget`（仅在启用预算上限时）；执行后按实际请求数结算。默认只按字典逐条请求，不再叠加 `-e` 扩展名膨胀，避免默认速率下长时间超时。
   - 内置模块在预算耗尽时暂停并让 UI 询问“已达请求预算上限，是否继续？”；拒绝则中止阶段，已完成发现保留；同意则追加预算并跳过已完成项恢复。
4. **非破坏性**
   - 仅允许 `GET`/`HEAD`；`HttpClient` 拒绝其他 HTTP 方法。不发送 POST/PUT/DELETE/PATCH，不提交表单，不携带认证头，不发送漏洞 payload。
   - 不做事漏洞验证、不探测 XSS/SQLi、不进行暴力破解、不做规避检测/代理轮换/UA 随机化、不无限爬虫（深度上限见 `max_depth`；当前内置爬虫仅限同源静态脚本收集）。
5. **数据与隐私**
   - 不保存响应体全文；不保存 cookie 值；JS 密钥与敏感模式默认脱敏；完整值只保留在当前进程内存中，不写入会话文件或默认报告。
   - 会话目录 `~/.recon-tui/sessions/<target-id>/session.json` 仅包含脱敏 Finding、阶段进度、blocked 记录、日志与原始输出；`Finding.full_value` 显式排除。
   - 不向任何外部服务发送发现结果。

## 安装

要求：Python 3.11+。推荐在项目根目录创建虚拟环境。

```bash
cd recon-tui
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
# 默认目录发现依赖 dirsearch（随包分发的版本；可选安装，缺失时工具会显式提示）
pip install 'dirsearch==0.4.3.post1' 'setuptools<81'
pip install -e .
recon-tui
```

也可以不安装为命令，直接运行：

```bash
python -m recon_tui.main
# 或
python main.py
```

可选外部增强工具（安装到 PATH 或在配置中指定路径）：`ffuf`、`subfinder`、`amass`、`httpx`（ProjectDiscovery）、`naabu`、`whatweb`、`wafw00f`、`gau`、`katana`。缺少这些工具时，对应复选框显示“不可用”；不影响内置模块。

命令行选项：

```text
recon-tui [--config PATH] [--resume] [--fallback-dir] [--version]
```

- `--resume`：启动时加载最近会话（完整敏感值不会从磁盘恢复）。
- `--fallback-dir`：显式选择目录发现内置降级模式（等同在阶段面板选择“内置降级模式”）。
- `--config`：指定 `config.yaml`。

## 使用流程

1. 启动后主屏为四栏布局；无目标时所有阶段运行按钮禁用。
2. **最快方式**：在左上“快速开始”粘贴 URL 后按回车（或点击“直接开始”）。URL 不带协议时默认补 `https://`；自动取主机为范围，域名目标自动追加 `*.主机`。随后直接运行 `active → fingerprint → js_analysis → notes`，不弹授权或阶段确认框；可随时按 Esc 中止。
3. 也可在“手动设置目标”填写名称、主域名、URL 列表、`in_scope`/`out_of_scope`，点击“添加目标”。提交即自动确认授权；`in_scope` 为空时自动加入主域名（域名目标还会加入 `*.主域名`）。
4. 手动点击任意阶段“运行”仍会弹出阶段确认框（阶段、目标、范围、预计请求数、当前预算）；确认后执行。
5. 主动阶段执行外部工具前，会再次弹出命令确认框，显示完整参数列表（`shell=False`）。
6. 运行中可按 Esc 或点击“中止”；已完成发现保留，阶段显示为已中止。
7. 在“发现总览”或分类表选择 Finding，右侧查看完整信息；敏感值点击“查看完整（二次确认）”并确认后仅在本地界面显示，带“仅本地查看，勿外传”提示。
8. “报告预览”默认脱敏；“导出（脱敏）”输入路径后写入；`导出完整` 会先弹出风险确认，再选择路径。完整值仅在当前进程仍持有内存副本时可导出。
9. 重新执行阶段会跳过已完成 URL/路径（内置 HTTP 探测、字典候选、内置目录、端口发现按 key 跳过）。
10. 可从“Dork”按钮查看并复制搜索骨架（不调用搜索引擎）；敏感文件探测复选框仍需显式勾选并在执行时确认。

### 恢复会话说明

- 阶段状态、已完成 key、预算用量、Finding、blocked、日志、原始输出会保存到 `~/.recon-tui/sessions/<target-id>/session.json`。
- 出于数据最小化，**页面 HTML 与 JS 文本不写入会话**。重启应用后，如果 `fingerprint`/`js_analysis`/`notes` 中仍有未完成阶段，应用会重置 `active`/`js_analysis` 的完成标记，提示用户重新执行主动探测/JS 收集以重新填充内存产物，之后再继续后续阶段。
- 完整敏感值仅存在内存，恢复后不可用“查看完整/导出完整”重建；需要重新采集。

## 配置

`~/.recon-tui/config.yaml`（不存在时使用默认值）：

```yaml
rate:
  max_rps: 5
  per_host_rps: 5
  # 0 = 不限制请求总数（默认）；填写正整数则视为请求预算上限
  max_total_requests: 0
  max_concurrency: 10
  request_timeout: 10
  max_depth: 3
  user_agent: "recon-tui/0.1 (authorized-security-test)"

# 字典覆盖（默认使用包内 rules/）
# wordlist: /absolute/path/to/dirsearch_wordlist.txt
# extra_wordlist: /absolute/path/to/extra_dirs.txt   # 仅内置降级模式追加到内置字典
# subdomain_wordlist: /absolute/path/to/subdomains.txt

# 用户规则目录（同名文件优先于内置规则）
rules_dir: "~/.recon-tui/rules"
session_dir: "~/.recon-tui/sessions"

# 外部工具路径覆盖（也可用环境变量 RECON_TUI_<ADAPTER>_PATH）
tool_paths:
  dirsearch: /opt/tools/dirsearch
  ffuf: /usr/local/bin/ffuf
  subfinder: /usr/local/bin/subfinder
  amass: /usr/local/bin/amass
  httpx: /usr/local/bin/httpx
  naabu: /usr/local/bin/naabu
  whatweb: /usr/local/bin/whatweb
  wafw00f: /usr/local/bin/wafw00f
  gau: /usr/local/bin/gau
  katana: /usr/local/bin/katana

# DNS 查询可指定解析服务器（默认使用系统配置）
dns:
  nameservers: []
  port: 53
```

环境变量 `RECON_TUI_HOME` 可整体覆盖 `~/.recon-tui` 根目录（规则、配置、会话）。`RECON_TUI_<ID>_PATH` 可覆盖单个工具路径（例如 `RECON_TUI_DIRSEARCH_PATH`）。

### 规则文件

内置规则位于 `recon_tui/rules/`；用户目录 `~/.recon-tui/rules/`（或 `rules_dir`）下的同名文件优先。

| 文件 | 用途 |
| --- | --- |
| `technologies.yaml` | 技术指纹规则（name/categories/headers/cookies/scripts/html/meta/url/js） |
| `waf_signatures.yaml` | WAF 存在性特征（headers/cookies/body） |
| `takeover_patterns.yaml` | CNAME 接管线索服务正则 |
| `secret_patterns.yaml` | JS/通用密钥正则（regex、group、redaction、severity） |
| `sensitive_patterns.yaml` | 邮箱、内网信息、PII 等敏感模式（同上，带 confidence） |
| `comment_patterns.yaml` | HTML 注释分类规则 |
| `dev_marker_patterns.yaml` | TODO 等 marker、console 调用、调试开关正则 |
| `error_signatures.yaml` | 错误页特征（id/label/regex/severity） |
| `header_notes.yaml` | 响应头分类名单 |
| `sensitive_files.yaml` | 敏感文件探测路径与严重度 |
| `subdomains_top5000.txt` | 内置子域字典 |
| `dirsearch_wordlist.txt` | 内置目录字典（2000 条，供 dirsearch 与降级模式使用） |

扩展方式：复制任意 YAML 到 `~/.recon-tui/rules/` 修改后重启即可；格式错误的规则会被忽略并在日志中体现（不会崩溃）。默认规则文件已覆盖验收所需的 WordPress、React、Express、Cloudflare、AWS Access Key、SQL/栈追踪错误等形态。

字典来源：内置字标改编自 [SecLists](https://github.com/danielmiessler/SecLists) 的 `Discovery/DNS/subdomains-top1million-5000.txt` 与 `Discovery/Web-Content/common.txt`（SecLists 以 MIT 许可发布；请保留出处）。

## 目录发现：dirsearch、ffuf 与降级模式

### 默认 dirsearch

- 默认 `directory_tool=dirsearch`。命令参数列表由 `recon_tui/adapters/dirsearch.py` 构造，永不使用 shell 字符串。
- 参数：`-u <target>`、`-w <wordlist>`、`-e <extensions>`、`--format=json`（旧版）或 `-O json`（0.5+）、`-o <tmp>`、`-t <max_concurrency>`、`--max-rate=<min(per_host_rps,max_rps)>`、`--timeout=<request_timeout>`、`--user-agent=<cfg.user_agent>`、`--exclude-status=404`、`--full-url`、`--no-color`。
- **UA 伪装关闭**：不传 `--random-agent`。旧版 dirsearch 的 `--random-agent` 是无值开关，新版也没有 `=false` 语法，因此以“缺省即禁用”实现；不会随机化或规避。
- 速率/并发：`--max-rate` 和 `-t` 直接由 `RateConfig` 转换，不得高于配置；外部进程运行期间按命令参数限速。
- 预算预扣：按 wordlist 行数 `Reserve`；若超过 `max_total_requests`，在确认命令前直接拒绝并提示“预计请求数超出预算上限”。
- 预算结算：`dirsearch` JSON schema 不提供总请求数字段。本实现从 stdout 的 `Wordlist size:` 与进度行（如 `80% 4/5`）解析实际请求数，取最大值结算；这比只看 JSON 结果更贴近实际请求。JSON 输出本身仍用于 Finding 解析。
- 输出解析：`results[].url/status/content-length/content-type/redirect` 映射为 `path` Finding（`source_module=dirsearch`，`source_stage=directory`）；输出 URL 再次通过 `ScopeChecker`。解析失败时保留 stdout/stderr 与 JSON 原文到“原始输出”面板，不阻塞其他适配器。
- 版本差异：适配器首次运行 `dirsearch --help` 探测格式参数；旧版（0.4.3，随包嵌入）使用 `--format=json`，新版（0.5+）使用 `-O json`。其他参数保持兼容。
- 中止：外部进程使用参数列表 `Popen(shell=False)` 启动并轮询中止事件；Esc/中止会终止进程（超时同样处理）。工具可用性/版本自检使用 `subprocess.run(参数列表, shell=False, timeout=...)`。

### ffuf（可选）

仅在阶段面板目录工具选择“ffuf”且用户确认命令后执行；此时不执行 `dirsearch`。命令使用 `-u <base>/FUZZ`、`-w`、`-of json -o`、`-t`、`-rate`、`-timeout`、`-fc 404`，参数全部来自 `RateConfig`。输出解析为同一 `path` Finding 结构（`source_module=ffuf`）。

### 内置降级模式

- 触发方式：
  1. 阶段面板选择“内置降级模式”（会先有明确确认）；
  2. `dirsearch` 不可用阶段确认后，点击“切换到内置降级”并再次确认阶段；
  3. 命令行 `--fallback-dir`。
- 行为：使用 `dirsearch_wordlist.txt`（约 2000 条，可由 `wordlist` 覆盖）+ `extra_wordlist` 用户字典（仅降级模式追加）+ `robots.txt` Disallow + JS 提取路径（若 JS 阶段已执行），通过统一 `HttpClient` 发起 `GET`（不读取响应体），逐路径经过 ScopeChecker、RateLimiter、预算；不递归、不跟随重定向。命中来源会标注“内置字典”“用户字典”“robots.txt”或“JS 端点”。
- Finding：状态 2xx/3xx/401/403 等生成 `path`（`source_module=builtin_dir_enum`，`tags` 含 `降级模式` 与来源），404 等不生成。
- 降级后顶部第一行显示“目录发现降级模式”，路径面板摘要同步标注。

### dirsearch 不可用

`available()` 自检会按以下顺序查找：配置 `tool_paths.dirsearch`、环境变量、当前 Python 可执行文件同级目录（开发环境 `.venv/bin`）、包内 `bundle/dirsearch`、PATH。找不到时：

- 阶段面板选择器显示 `dirsearch（不可用）`，显示：
  `dirsearch 不可用，请检查安装或使用 --fallback-dir 切换到内置字典模式。`
- 点击运行后阶段在发起任何请求前失败，弹出显式确认框；不静默执行内置降级；用户确认后才切换并需要重新确认阶段。

### 其他外部增强适配器

| 工具 | 阶段 | 调用/解析 |
| --- | --- | --- |
| `subfinder` | dns_enum | `-d <domain> -oJ -silent`，解析 JSON lines 的 host |
| `amass` | dns_enum | `enum -d <domain> -json <file> -silent`，解析 JSON lines |
| `httpx` | active | `-u <url> -json -silent -no-color -timeout ... -rate-limit ... -threads ...`，解析状态/title/tech/webserver |
| `naabu` | port_scan | `-host <domain> -json -silent -rate ... -timeout ... -top-ports 100` |
| `whatweb` | fingerprint | `--log-json <file> --no-errors --color=never <url>`，解析 plugins |
| `wafw00f` | fingerprint | `-a -o <file> -f json <url>`，解析 detected/firewall |
| `gau` | passive | `--subs <domain>`，解析 URL 行 |
| `katana` | js_analysis | `-u <url> -jsonl -silent -d <max_depth> -c ... -rl ...`，解析 endpoint |

- 所有适配器在用户显式勾选、启用增强模式并确认命令后执行；未安装的增强工具显示“不可用”并在运行日志中给出安装提示，不会静默替代或阻塞内置模块。
- 各工具输出 schema 会随版本变化；解析失败时原始 stdout/stderr 保留在“原始输出”，不影响其他适配器。上述参数基于常见版本，若你的版本参数不同，请修改 `recon_tui/adapters/` 对应类并用 `tool_paths` 指向可执行文件。
- 这些工具都只是增强；缺失不影响内置模块独立运行。

## 打包（PyInstaller）

`scripts/build.sh` 会：

1. 在独立构建环境（默认 `BUILD_VENV=/root/recon-build-venv`，可用环境变量覆盖）安装 `requirements-build.txt`：运行依赖、PyInstaller、`dirsearch==0.4.3.post1`、兼容 `setuptools<81`。
2. 用 `packaging/dirsearch.spec` 把 dirsearch 打成单文件 `dirsearch`（含其依赖）。
3. 用 `packaging/recon-tui.spec` 把主程序和 `DIRSEARCH_HELPER` 打进同一单文件 `recon-tui`，并把 rules、`ui/theme.tcss`、Textual/Rich 等数据一并收集。
4. 产物位于 `dist/recon-tui`（Linux）。

```bash
BUILD_VENV=/tmp/recon-build-venv BUILD_ROOT=/tmp/recon-build-output bash scripts/build.sh
./dist/recon-tui --version
```

如需 Python wheel（含规则、主题与包数据）：

```bash
pip wheel . --no-deps -w dist
```

- 启动后在冻结环境中，`package_root()` 指向 `_MEIPASS/recon_tui`；适配器首先在 `_MEIPASS/recon_tui/bundle/dirsearch/dirsearch` 查找嵌入的 dirsearch。
- 如果 dirsearch 因构建环境问题未嵌入，界面会明确显示“dirsearch 不可用”，不会假装已安装。
- 其他增强工具（ffuf 等）不随包嵌入；它们是可选增强，缺失时显式提示。
- 如果没有 PyInstaller 环境，仍可按“安装”一节以 Python 方式运行；内置模块可独立运行。

## 测试与验证

```bash
source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q
```

当前测试（33 项）覆盖：

- ScopeChecker 域名/通配符/CIDR/URL 前缀/越界优先级/blocked 记录。
- 预算预扣与结算、令牌桶预算耗尽、取消事件。
- HttpClient Set-Cookie 脱敏、越界重定向阻断、初始越界、非 GET/HEAD 方法拒绝。
- 被动 crt.sh / Wayback / WHOIS / PTR 解析、来源与置信度。
- DNS 记录、字典枚举、泛解析降级、接管线索、范围外候选不发查询。
- HTTP 探测、robots、sitemap、TLS（自签本地 HTTPS，SAN/到期）、技术指纹（Express + React）、WAF。
- JS 端点、密钥脱敏与 `full_value`、Source Map 不下载。
- 备注全量提取、聚合（HTML+JS 相同 TODO）、敏感模式脱敏、错误页片段、会话文件不含原始值。
- 敏感文件探测：显式确认、仅 HEAD、仅存在性、未授权目标在引擎层拒绝且无请求。
- dirsearch 缺失不静默降级、预算预检拒绝、范围拒绝、真实 dirsearch 端到端、ffuf 显式选择、内置降级。
- Textual headless UI：四栏、URL 回车快速开始、自动授权、阶段确认、加载目标自动确认、dirsearch 缺失降级流程、预算暂停拒绝保留发现、敏感值二次确认与不落盘。

静态安全核查：

```bash
# 应无输出：
grep -RInE '\b(eval|exec)\s*\(' recon_tui main.py scripts
grep -RIn 'shell\s*=\s*True' recon_tui main.py scripts
grep -RInE 'requests\.(post|put|delete|patch)' recon_tui
```

已知的全局约束：

- 不构造 POST/PUT/DELETE/PATCH 请求；HTTP 方法白名单仅 `GET`、`HEAD`。
- `urllib.request`、`socket`、`ssl` 的实际网络调用集中在 `recon_tui/core/http_client.py`（其余模块仅使用 `urllib.parse`）。
- 全项目无 `eval(`/`exec(`；无 `shell=True`；外部进程均为参数列表。
- 外部工具执行路径使用 `Popen(参数列表, shell=False)` 以支持即时中止；可用性/版本探测使用 `subprocess.run(参数列表, shell=False, timeout=...)`。

## 已知限制与注意事项

- **仅授权测试**：范围约束与速率/预算限制是硬编码的，但工具不能替你判断法律授权；请自行确保证据与授权文件。
- 不执行 JavaScript；由 JS 动态渲染的页面、加密/混淆脚本中的注释与配置可能无法提取，相关 Finding 需人工复核。
- 技术指纹和 WAF 识别基于静态规则，可能误报/漏报；WAF 识别不做绕过。
- 敏感模式仅按正则匹配，未验证密钥有效性，可能误报；默认脱敏，查看完整/导出完整需人工确认并承担保管责任。
- 备注分类是启发式的（例如含版本号即 `page_comment`）；`dev_marker`/`page_comment` 需人工判断。
- `dirsearch` 的 JSON 输出没有请求数字段；预算结算依据 stdout 的 `Wordlist size`/进度与预扣估算（见上文）。
- 外部适配器参数/解析覆盖常见版本 JSON 输出；不同版本可能需要调整，解析失败时保留原始输出。
- 会话不持久化页面 HTML/JS 以降低敏感数据落盘风险；重启后依赖这些内存产物的阶段需要重跑主动探测/JS 收集。
- 内置爬虫仅同源脚本收集，不做深度递归抓取；`katana` 等外部爬虫的深度由工具参数限制但不在 RangeChecker 层面逐 URL 控深，解析结果仍逐条范围校验。
- 工具不会发送认证凭据、不会登录、不会提交表单；若必须认证探测，请在本工具之外按其授权流程处理，本工具当前不接收/持久化认证头。
- 对于 `.git/HEAD` 的命中，仅记录存在性，不继续探测 `.git/objects` 或其他 Git 对象。
- 不保证第三方公开数据源（crt.sh、Wayback、WHOIS）的可用性与数据完整性。
- 仅用于防御性安全测试和授权范围内的人工复核。

## 项目结构

```text
recon-tui/
├── main.py
├── pyproject.toml
├── requirements.txt
├── requirements-build.txt
├── requirements-dev.txt
├── packaging/
│   ├── dirsearch.spec
│   └── recon-tui.spec
├── scripts/
│   ├── build.sh
│   └── dirsearch_entry.py
├── recon_tui/
│   ├── main.py
│   ├── core/           # model / scope / ratelimit / safety / http_client / dns_client / engine / context / storage / config
│   ├── modules/        # passive / dns / active / fingerprint / directory / js / notes
│   ├── adapters/       # base / dirsearch / ffuf / 其他外部工具 / registry
│   ├── rules/          # YAML 规则与内置字典
│   ├── report/         # markdown 报告 / 脱敏
│   ├── ui/             # Textual 应用、四栏、对话框、主题
│   └── bundle/dirsearch/ # 构建期嵌入的 dirsearch 辅助程序位置说明
├── tests/              # 33 项自动化测试（本地 HTTP/HTTPS 目标 + headless Textual）
└── docs/screenshots/
```

## 免责声明

本工具用于**已获授权的安全测试、防御性核查与人工审计辅助**。使用者应自行确保持有合法授权，遵守适用法律与测试约定。作者不对未授权使用、滥用或由此产生的任何损失负责。
