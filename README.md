<div align="center">

# 🛡️ Site Behavior Auditor (SBA)

**高性能 WordPress 全链路安全加固、WAF 防护、行为审计、iOS 风格登录与 SMTP 综合运维套件**

**High-Performance WordPress Security Suite: WAF, Behavioral Auditing, iOS-Style Auth Box & SMTP Service**

[![Version](https://img.shields.io/badge/Version-4.5.2-2271b1?style=flat-square)](./Site-Behavior-Auditor.php)
[![WordPress](https://img.shields.io/badge/WordPress-6.0%2B-0073aa?style=flat-square)](https://wordpress.org/)
[![PHP](https://img.shields.io/badge/PHP-7.4%20%7C%208.x-777bb4?style=flat-square)](https://www.php.net/)
[![i18n](https://img.shields.io/badge/i18n-zh__CN%20%7C%20en__US-1e8e3e?style=flat-square)](./languages/)
[![License](https://img.shields.io/badge/License-GPL%20v2%2B-orange?style=flat-square)](./LICENSE)

[简体中文](#-简体中文) · [English](#-english) · [界面预览 / Screenshots](#-界面预览--screenshots)

</div>

---

## 🇨🇳 简体中文

**SBA (Site Behavior Auditor)** 是一款专为 WordPress 打造的轻量级、单文件、生产级安全防御与流量行为审计套件。  
它整合了 **应用层 WAF、入口物理封锁、SSRF 防御、百万级分层内存缓存统计引擎、ip2region 本地 IPv4/IPv6 归属地查询、iOS 风格前台登录面板与内置 SMTP 发信服务**，兼顾个人博客到中大型高并发（支持百万级 PV）站点的长期稳定运行。

### ✨ 核心亮点

#### 1. ⚡ 百万级分层缓存引擎（无 Redis 也能跑得稳）
自动识别运行环境，无需手动开关 Redis，按以下优先级无缝适配：

| 运行层级 | 缓存驱动 | 正常 PV 写库开销 | CC 限流 / 拦截写库 | 适用规模 |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1（最佳）** | **Redis / Memcached**（WordPress External Object Cache） | **0 同步 SQL**（16 分片内存原子缓冲 + `fastcgi_finish_request` 异步每百行批量落库 + 5 分钟 Cron） | **0 同步 SQL**（8 分片内存队列 + 采样去重 + 批量落库） | 百万级+ PV / 多容器集群 |
| **Tier 2（单机高速）** | **PHP APCu** | **0 同步 SQL**（全内存 16 分片写缓冲） | **0 同步 SQL** | 30 万 ~ 100 万+ PV / 单机 |
| **Tier 2.5（无 Redis 容器）** | **Linux `/dev/shm`** 固定 64 分片内存桶 | 1 条索引直写 `dis_stats`（消除 `wp_options` 写放大） | **0 SQL / 0 磁盘 I/O**（CC 限流 & 心跳去重全走内存盘） | 5 万 ~ 30 万 PV / 无 Redis Docker |
| **Tier 3（兜底兼容）** | **纯 MySQL 降级 / 强制直写模式** | 1 条直写 + Autoload 门禁（0 额外查询） | 自动分批清理过期 `_transient_sba_*` 防 `wp_options` 膨胀 | 任意共享主机 / Windows |

- **全站静态缓存友好**：开启「AJAX 异步统计」后，自动适配 Nginx FastCGI Cache / Cloudflare APO / WP Rocket，**不在可缓存 HTML 响应头输出 `Set-Cookie`**，不击穿静态缓存，并具备三级 15 秒无损防重计数。
- **大表运维不锁表、不 OOM**：每日清理采用 `LIMIT 5000` 分批删除；每周表优化自动跳过 >200 MB 大表；设置页 >10 MB 大表采用 `O(1)` 元数据行数估算；CSV 导出与排行榜同步全量游标流式分批处理。

#### 2. 🛡️ 深度 WAF 防护与精准零误杀
- **高危探测与注入拦截**：覆盖目录穿越、敏感文件/配置备份（`.env` / `.git` / `.sql` / `.ssh` / `wp-config` / `composer.json` / `docker-compose.yml` 等）、压缩包扫描、PHPUnit/Actuator 漏洞探测、自动化扫描器 UA、隐藏蜜罐陷阱（Honeypot）、作者枚举、REST API `/wp/v2/` 敏感端点锁与 XML-RPC `pingback.ping` / `system.multicall` 防护。
- **O(1) 预编译 IP/CIDR 引擎**：完整支持 IPv4、IPv6 及 `::ffff:` 映射地址解包，支持单个 IP 与任意掩码 CIDR 黑白名单，支持**惯犯累计自动永久封禁**。
- **恶意请求不污染统计**：仅对通过全部安全检验的合法前台访问计入 UV/PV 与访客轨迹，被拦截的恶意流量只记录在「拦截日志」与「威胁排行榜」。

#### 3. 🐳 Docker / K8s 内网与 Cloudflare 原生保护
- **Docker/内网保护（默认开启）**：自动识别并豁免 `172.16.0.0/12`、`10.0.0.0/8`、`192.168.0.0/16`、`100.64.0.0/10`、`127.0.0.1`、`::1` 等容器/内网地址，彻底杜绝容器 `HEALTHCHECK`（`curl`/`wget`）、反代回源或内部 `wp-cron` 被误拦截或拉黑。
- **SSRF 出站防御（兼容 HTTPS SNI 与容器回环）**：通过 cURL `CURLOPT_RESOLVE` 实现 DNS Rebinding 防护（完整保留域名与 TLS 证书校验），智能放行本站及 Docker 内部 WP 核心回环端点，同时严防 `169.254.0.0/16` 云元数据及 Redis/MySQL/Docker API 等高危内网端口探测。
- **Cloudflare 官方节点感知**：内置 Cloudflare 全球 IPv4/IPv6 官方网段，自动进入「只审计不拦截」模式且禁止永久封禁；提供实时请求头诊断框与反代配置错配主动提醒。

#### 4. 🔒 入口物理封锁 + iOS 风格前台登录面板 + SMTP
- **物理封锁登录入口**：在最早期拦截未授权访问 `wp-login.php` 与 `wp-admin`，支持自定义前台登录页接管 `login_url`，并配备**一键生成 24 位强应急密钥**（访问 `域名/?sba_key=密钥` 随时自助加白并解除全部封禁）。
- **iOS 风格前台面板 `[sba_login_box]`**：纯 AJAX 交互，支持登录、邮箱激活注册（含密码强度指示器与明暗切换）、防枚举找回密码、服务端强制验证码校验与 24h 防爆破锁定。
- **内置 SMTP 服务**：支持 TLS/SSL/无加密、安全密码保留（修改其他项不清空密码）、15 秒超时保护与一键测试发信。

#### 5. 📊 现代化响应式后台（桌面 + 手机端全适配）
- **可视化监控台**：5 分钟在线、今日 UV/PV/拦截、30 天趋势图（Chart.js + 离线 SVG 兜底）、30 天审计详表、近 7 天 Top 6 攻击类型分布、带搜索/日期筛选的访客轨迹与拦截日志、一键封禁/加白、防公式注入的 UTF-8 BOM CSV 导出。
- **移动端卡片化表格**：手机端自动切换为纵向卡片布局，彻底消除 IP/URL 挤压变形，支持 2×2 统计卡片与非阻塞 Toast 提示。
- **运维工具箱**：支持登录锁定集中解封、威胁排行榜一键同步并过滤 CF/内网节点、JSON 配置脱敏导出与迁移导入、分片续传 ip2region `.xdb`（含完整性校验与原子替换）、以及默认安全保留数据的 `uninstall.php` 卸载机制。

---

### 📋 环境要求

- **WordPress**：`6.0+`
- **PHP**：`7.4` / `8.0` / `8.1` / `8.2` / `8.3+`（推荐启用 Zend OPcache）
- **推荐缓存（可选，中大型站点强烈推荐）**：Redis Object Cache、Memcached 或 PHP `apcu` 扩展
- **目录权限**：`wp-content/uploads/` 可写（用于存放本地 ip2region `.xdb` 归属地库）

### 🚀 安装与快速上手

1. **上传并启用插件**
   将整个仓库文件夹上传至 `wp-content/plugins/site-behavior-auditor/`，在 WordPress 后台「插件」中启用即可自动建表并初始化定时任务。
2. **部署前台登录入口（开启入口物理封锁前必做）**
   在侧边栏（外观 → 小工具 → 自定义 HTML）或独立登录页插入短代码：
   - `[sba_login_box]` — iOS 风格登录 / 注册 / 找回密码面板
   - `[sba_stats]` — 实时在线 / 今日访客 / 今日浏览统计卡片（内置 60 秒缓存）
3. **配置安全基础项（全行为审计 → 防御设置）**
   - 点击 **🎲 生成随机密钥** 保存你的应急解封链接；
   - 查看「**IP 信任来源**」下方实时诊断框，选择与 CDN/反代匹配的值（Cloudflare / Nginx / XFF），确认显示 **`公网有效`**；
   - 如使用了全站静态缓存（Nginx FastCGI / Cloudflare APO / WP Rocket），勾选「**AJAX 异步统计**」；
   - 在页面底部「**IP 归属地库分片上传**」上传 `ip2region_v4.xdb`（及可选 `ip2region_v6.xdb`），并核对「**服务器环境检测**」中的内存缓存引擎状态。
4. **（可选）官方 ip2region IPv6 支持**
   如需完整 IPv6 归属地解析，确保 `lib/ip2region/xdb/Searcher.class.php` 存在（缺失时插件会自动降级为内置 IPv4 简化引擎，不影响运行）。

### 📌 短代码一览

| 短代码 | 功能说明 | 缓存优化 |
| :--- | :--- | :--- |
| `[sba_login_box]` | iOS 风格登录 / 注册 / 找回密码前台面板 | 自动刷新 Nonce，兼容全站静态缓存；状态 300s 内存缓存 |
| `[sba_stats]` | 侧边栏在线人数、今日 UV、今日 PV 统计卡片 | 整块 HTML 60 秒内存/Transient 缓存，百万级 0 额外 SQL |

---

## 🇺🇸 English

**SBA (Site Behavior Auditor)** is a lightweight, production-grade WordPress security hardening, WAF, behavioral auditing, authentication, and SMTP suite engineered for everything from personal blogs to high-traffic, million-PV sites.

### ✨ Key Features

#### 1. ⚡ Multi-Tier High-Performance Caching Engine (Works Great With or Without Redis)
Automatically detects your runtime environment — no manual Redis toggle required:

| Tier | Cache Driver | Normal PV DB Overhead | Rate-Limit / Block DB Load | Target Scale |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1 (Optimal)** | **Redis / Memcached** (WP External Object Cache) | **0 sync SQL** (16-shard RAM atomic buffers + async multi-row batch flush via `fastcgi_finish_request` & 5-min Cron) | **0 sync SQL** (8-shard RAM queue + dedup sampling + batch flush) | 1M+ PV/day / Multi-Node |
| **Tier 2 (Fast Single-Node)** | **PHP APCu** | **0 sync SQL** (in-memory 16-shard write-back buffer) | **0 sync SQL** | 300K – 1M+ PV/day |
| **Tier 2.5 (No-Redis Docker)** | **Linux `/dev/shm`** (64 fixed RAM shards) | 1 indexed upsert to `dis_stats` (zero `wp_options` write amplification) | **0 SQL / 0 Disk I/O** for CC rate-limiting & AJAX dedup | 50K – 300K PV/day |
| **Tier 3 (Universal Fallback)** | **Pure MySQL / Force Direct Mode** | 1 upsert + autoloaded gate maps (0 extra SELECTs) | Automatic batched GC of expired `_transient_sba_*` rows | Shared Hosting / Windows |

- **Full-Page Static Cache Safe**: When **AJAX Async Stats** is enabled (for Nginx FastCGI Cache, Cloudflare APO, WP Rocket, etc.), SBA stops emitting `Set-Cookie` on cacheable HTML `GET` responses and performs 3-tier 15-second deduplication so cache hit rates remain intact and PVs are never double-counted.
- **Large-Table & Low-Memory Safety**: Chunked daily log retention (`LIMIT 5000`), skipping `OPTIMIZE TABLE` on tables ≥ 200 MB, `O(1)` `SHOW TABLE STATUS` estimates for tables > 10 MB, and cursor-based streaming for CSV exports and Threat Ranking syncs.

#### 2. 🛡️ Deep WAF & Zero-Noise Analytics
- **Comprehensive Attack Blocking**: Directory traversal, sensitive file & backup probing (`.env`, `.git`, `.sql`, `.ssh`, `wp-config`, `composer.json`, `docker-compose.yml`, etc.), archive probes, PHPUnit/Actuator scans, automated scanner UAs, hidden honeypot traps, author enumeration, `/wp/v2/` REST API lockdown (with custom namespace whitelist), and XML-RPC `pingback.ping` / `system.multicall` blocking.
- **Compiled `O(1)` IP/CIDR Engine**: Full bit-accurate IPv4, IPv6, and IPv4-mapped (`::ffff:`) matching for whitelists and permanent bans, plus **Auto Permanent Ban** for repeat offenders.
- **Clean Traffic Metrics**: Visitor tracking executes **only after** all WAF, honeypot, UA, and CC checks pass — blocked bots and scanners only appear in **Blocked Logs** and **Threat Ranking**, never inflating UV/PV or polluting **Visitor Tracks**.

#### 3. 🐳 Docker / K8s Internal & Cloudflare Awareness
- **Internal / Docker Protection (Enabled by Default)**: Exempts `172.16.0.0/12`, `10.0.0.0/8`, `192.168.0.0/16`, `100.64.0.0/10`, `127.0.0.1`, `::1`, and mapped IPv6 addresses so Docker `HEALTHCHECK` (`curl`/`wget`), upstream proxies, and internal `wp-cron` calls are never falsely blocked.
- **HTTPS-Safe SSRF Protection**: Uses cURL `CURLOPT_RESOLVE` for DNS Rebinding defense without breaking HTTPS SNI or TLS certificates; safely permits site & container WP loopback endpoints (`wp-cron.php`, `admin-ajax.php`, `wp-json/`) while strictly blocking cloud metadata (`169.254.0.0/16`) and sensitive internal ports (Redis, MySQL, Docker Daemon, etc.).
- **Cloudflare Official IP Awareness**: Preloaded with official Cloudflare IPv4/IPv6 ranges in audit-only mode (never permanently banned), paired with a live IP header diagnostic box and reverse-proxy misconfiguration alert.

#### 4. 🔒 Physical Entrance Lock, iOS-Style Auth Panel & Built-In SMTP
- **Entrance Lockdown**: Blocks unauthenticated access to `wp-login.php` and `wp-admin` early in `init`, supports custom frontend login URL redirection, and includes a **24-character Emergency Key generator** (`domain/?sba_key=KEY`) for instant self-whitelisting and unblock.
- **iOS-Style Frontend Auth `[sba_login_box]`**: AJAX Login, email-activated Registration (with password strength meter & visibility toggle), enumeration-safe Forgot Password, server-enforced math captcha, and 24-hour brute-force lockout with throttled email alerts.
- **Built-In SMTP Service**: Supports TLS/SSL/None, safe password preservation when editing other fields, 15s connection timeout, and one-click test email delivery.

#### 5. 📊 Mobile-First Admin UI & Operations Toolkit
- **Audit Dashboard**: 5-minute online count, Today's UV/PV/Blocked KPIs, 30-day Chart.js trend graph (with offline SVG fallback), 30-day audit table, Top 6 attack reasons (7 days), searchable Visitor Tracks & Blocked Logs, quick Ban/Whitelist actions, and formula-safe UTF-8 BOM CSV export.
- **Responsive Mobile Card Tables**: Automatically converts wide admin tables into clean vertical cards on phones (≤ 782px) with zero horizontal squishing and non-blocking toast notifications.
- **Maintenance & Portability**: Login-lock management panel, Threat Ranking sync with CF/Internal IP filtering, redacted JSON config export/import, resumable chunked `.xdb` uploader (with integrity verification & atomic swap), full `zh_CN` / `en_US` i18n (`.pot`/`.po`/`.mo`), and opt-in clean `uninstall.php`.

---

### 📋 Requirements

- **WordPress**: `6.0+`
- **PHP**: `7.4` or `8.x` (Zend OPcache recommended)
- **Recommended Cache (Optional, best for 300K–1M+ PV)**: Redis Object Cache, Memcached, or PHP `apcu`
- **Permissions**: Writable `wp-content/uploads/` directory (for local ip2region `.xdb` files)

### 🛠️ Quick Start

1. **Install & Activate**: Upload the plugin directory to `wp-content/plugins/site-behavior-auditor/` and activate it in WordPress Admin.
2. **Deploy Frontend Shortcodes**: Add a Custom HTML widget (or dedicated page) with `[sba_login_box]` before enabling Physical Entrance Lock, and optionally `[sba_stats]` for live sidebar metrics.
3. **Configure Settings (`Behavior Audit → Security Settings`)**:
   - Generate and save a strong **Emergency Key**;
   - Verify the live **IP Trust Source** diagnostic box shows **`Valid Public IP`**;
   - Enable **AJAX Async Stats** if using full-page HTML caching;
   - Upload `ip2region_v4.xdb` (and optional `ip2region_v6.xdb`) at the bottom of the page and confirm your detected **RAM Cache Engine** in **Server Environment**.

### 📌 Shortcodes

| Shortcode | Description | Caching |
| :--- | :--- | :--- |
| `[sba_login_box]` | iOS-style Login / Register / Forgot Password panel | Live nonce refresh (full-page cache safe) + 300s RAM status cache |
| `[sba_stats]` | Sidebar Online / Today Visitors / Today PV card | 60s full-HTML RAM/Transient cache (0 SQL on cache hit) |

---

## 🖼️ 界面预览 / Screenshots

### 1. 可视化行为审计仪表盘 / Audit Dashboard & Visitor Tracks
<p align="center">
  <img src="docs/screenshots/dashboard-overview.jpg" alt="SBA Audit Dashboard" width="92%">
</p>

### 2. 拦截日志（含内网/Docker 保护标识与 CSV 导出）/ Blocked Logs
<p align="center">
  <img src="docs/screenshots/blocked-logs.jpg" alt="SBA Blocked Logs" width="92%">
</p>

### 3. 高频威胁排行榜 / High Frequency Threat Ranking
<p align="center">
  <img src="docs/screenshots/threat-ranking.jpg" alt="SBA Threat Ranking" width="92%">
</p>

### 4. 防御设置、Docker 保护与 SSRF / Security Settings & SSRF Defense
<p align="center">
  <img src="docs/screenshots/security-settings.jpg" alt="SBA Security Settings" width="92%">
</p>

### 5. ip2region 分片上传、环境检测与数据库维护 / XDB Upload, Server Env & DB Maintenance
<p align="center">
  <img src="docs/screenshots/xdb-env-maintenance.png" alt="SBA Server Environment and Maintenance" width="92%">
</p>

### 6. 内置 SMTP 邮件服务 / Built-In SMTP Mail Settings
<p align="center">
  <img src="docs/screenshots/smtp-settings.png" alt="SBA SMTP Mail Settings" width="92%">
</p>

### 7. iOS 风格前台登录面板 / iOS-Style Frontend Auth Panel (`[sba_login_box]`)
<p align="center">
  <img src="docs/screenshots/login-box-login.png" alt="iOS Login" width="210" valign="top">
  &nbsp;
  <img src="docs/screenshots/login-box-register.png" alt="iOS Register" width="210" valign="top">
  &nbsp;
  <img src="docs/screenshots/login-box-forgot.png" alt="iOS Forgot Password" width="210" valign="top">
  &nbsp;
  <img src="docs/screenshots/login-box-welcome.png" alt="iOS Logged In" width="210" valign="top">
</p>

---

## 📂 项目目录结构 / Repository Structure

```text
Site-Behavior-Auditor/
├── Site-Behavior-Auditor.php           # 主插件入口（安全门禁、WAF、缓存统计、登录面板、SMTP、后台 UI）
├── uninstall.php                       # 规范卸载清理脚本（默认保留数据，可按需开启全量清理）
├── languages/
│   ├── site-behavior-auditor.pot       # 多语言翻译模板 (494 strings)
│   ├── site-behavior-auditor-en_US.po  # 英文翻译源文件
│   └── site-behavior-auditor-en_US.mo  # 英文编译语言包
├── lib/ip2region/                      # 官方 ip2region XDB 查询类库（支持 IPv4 + IPv6）
├── docs/screenshots/                   # README 展示截图
├── LICENSE                             # GPL v2 License
└── README.md                           # 中英文双语说明文档
```

---

## 🤝 致谢 / Acknowledgments

- High-performance offline IP geolocation powered by [ip2region](https://github.com/lionsoul2014/ip2region).
- Traffic visualization powered by [Chart.js](https://www.chartjs.org/) (with zero-dependency built-in SVG fallback).

## 📄 开源协议 / License

Licensed under the **GPL v2 or later** — see [LICENSE](./LICENSE) for details.

---

<div align="center">
  <sub>Developed by <strong>Stone</strong> · Architect-grade security & observability for the WordPress ecosystem.</sub>
</div>
