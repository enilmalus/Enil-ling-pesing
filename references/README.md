# references/ 目录说明

本目录存放 SKILL.md 主流程之外的全部细节，遵循渐进式披露：主文件只做路由，这里才是细节的落点。

## 规划结构

```
references/
├── README.md                      # 本文件
├── playbooks/                     # 32 个可直接路由的 playbook（31 类漏洞 + arch-detect；_template 为写作模板不计）
│   ├── _template.md               # 作者模板（非路由目标，写新 playbook 时参考）
│   ├── arch-detect.md             # 架构识别与按栈定向（五层判栈特征 → 7 语言×9 类攻击面矩阵 → 按栈探测顺序；Phase 2 收尾必做判栈）
│   ├── sqli.md                    # P0/P1 深挖
│   ├── xss.md
│   ├── ssrf.md
│   ├── idor-authz.md
│   ├── file-upload.md
│   ├── mass-assignment.md         # 批量赋值/过度绑定（非 REST/GraphQL 的通用场景；REST 见 api-testing §4.2）
│   ├── encoding-charset-boundary.md # 解析与规范化差异（分层判定方法；编码变换清单见 waf-bypass §4.1）
│   ├── pre-auth-surface.md        # 认证前可达面清点方法（服务清单见 unauth-access）
│   ├── csv-excel-injection.md     # CSV/Excel 公式注入（导出功能）[PayloadsAllTheThings]
│   ├── websocket.md               # WebSocket 测试 + CSWSH [PayloadsAllTheThings]
│   ├── prototype-pollution.md     # 原型污染 CSPP/SSPP/gadget [PayloadsAllTheThings]
│   ├── ldap-xpath-injection.md    # LDAP/XPath 注入 [PayloadsAllTheThings]
│   ├── ssti.md
│   ├── rce-deserialization.md
│   ├── xxe.md
│   ├── logic-flaws.md
│   ├── oauth-jwt-saml.md
│   ├── graphql.md
│   ├── race-conditions.md
│   ├── request-smuggling.md
│   ├── waf-bypass.md
│   ├── api-testing.md
│   ├── unauth-access.md           # 未授权访问（P0）
│   ├── info-disclosure.md         # 信息泄露（P0）
│   ├── path-traversal.md          # 路径遍历/LFI
│   ├── csrf-open-redirect.md      # CSRF/开放重定向
│   ├── cors-host-header.md        # CORS/Host 头/缓存投毒
│   ├── nosql.md                   # NoSQL 注入
│   ├── llm-prompt-injection.md    # LLM/AI 提示注入
│   ├── mobile-iot.md              # 精简版
│   └── cloud.md                   # 精简版
├── dictionaries/                  # 国产指纹/默认凭据/高频参数
│   ├── 00-index.md
│   ├── chinese-srcfingerprints.md
│   └── default-credentials-cn.md
├── templates/
│   ├── report-template.md         # Phase 5 报告模板（md 骨架，含 WSTG 覆盖声明 + 提交前验证门）
│   ├── state-tracking.md          # 长任务状态外化模板（Phase 2 起落盘，每产生一个结论/一次阻塞即追加；§0 为并行分区）
│   ├── state-global.md            # 并行模式·全局状态骨架（仅主进程写：单元清单/共享资源占用/配额/汇总/裁决）
│   └── state-unit.md              # 并行模式·单元状态骨架（各单元自写：已测入口/候选/阻塞归因/配额/回执草稿）
└── notes/                         # 实战方法论、研究蒸馏与自研绕过技巧（实战类均数据脱敏）
    ├── signal-driven-playbook.md # 信号驱动打法（功能点→第一反应 / 现象→假设 / 卡住→转向 + 时间盒 + 链式扩大 14 条）
    ├── false-positive-decision-trees.md # 误判判定决策树（签名缺失/接口名推测/服务端发外部请求/用户自定义字段/自动化命中 + 水洞清单 + 证据链六问）
    ├── js-reverse-and-encrypted-traffic.md # JS 逆向与前端加密流量（值不值得逆的判据 / Burp 插件按卡点选 / 断点定位 / 算法判别 / sign 还原 / jsrpc 调原站函数）
    ├── edusrc-cnvd-and-batch.md  # EDU SRC / CNVD 通用证书 / 同构系统批量作业（**§0 合规前置** + 行业结构打法 + CNVD 通用三要素与取证口径 + 速率纪律）
    ├── mftcc-vue-microfrontend.md # 微前端+微服务网关架构方法论（某保理平台两轮实战沉淀）
    ├── empirecms-cms.md          # 帝国 EmpireCMS 方法论（stock 源码白盒对照/cookie 伪造链/负向锚点/痕迹纪律）
    ├── multi-target-orchestration.md # 多子域/多站点并行编排（聚类→分治→交叉回归→矩阵报告）
    ├── parallel-orchestration.md  # 多任务并行编排协议（并行度决策表 / 单元切分 / 派发 brief 六字段 / 回执契约 / 隔离矩阵 / 汇总规则 / 自检串行）
    ├── qiyuesuo-cms-storage.md   # 契约锁/电子签平台+官网CMS链+对象存储+DLP交付（三轮实战沉淀）
    ├── jeecg-boot.md             # JeecgBoot（含定制版）管理端越权方法论（/sys 读写分开普查、GET 探 405 判可达、任意表/列读取、上传功能越权、定时任务「能入库≠能执行」的源码核对法、审计日志二次挖掘）
    ├── self-check-methodology.md # 收尾自检方法论（报告初稿后必跑的 5 轮框架 + 六条核心教训 + 自检自身的纪律（含结论不得超出证据边界）+ 交付前全量复现验证（复测三态 reproduced/fixed/inconclusive））
    ├── methodology-standards-map.md # PTES/WSTG/NIST 800-115/OSSTMM/ATT&CK 对齐映射 + WSTG 12 类查漏表
    ├── llm-agent-pentest-research.md # LLM 渗透代理论文蒸馏（PentestGPT/EnIGMA/Cybench 等→操作纪律）
    ├── ad-initial-access.md       # AD 域渗透·初始访问（博客 HTB writeup 系列沉淀：零凭据→域内立足）
    ├── ad-post-compromise.md      # AD 域渗透·立足后（Kerberos-only 纪律/BloodHound/ACL 接管链/Shadow Credentials/ADCS（ESC 判读·ESC1·ESC7）/LAPS/SeBackup/KrbRelay/域内隧道）
    ├── windows-mssql-lowpriv-surface.md # 低权 MSSQL 信息面（CONNECT SQL 下限判据 / xp_dirtree 文件系统枚举 / impacket `Unknown Token` 解析坑与 INSERT…EXEC 绕法 / 备份包点开头文件）[HTB-Manager 沉淀]
    ├── privesc-linux-windows.md   # Linux/Windows 本机提权检查（枚举层默认可做/利用层授权门控）
    ├── dotnet-client-re.md        # .NET 客户端逆向（dnSpy 定位后门/还原私有协议/反序列化前置）
    ├── windows-hardened-execution.md # Windows 执行受限主机（AppLocker/按程序拦出站/周期还原）：宿主内执行·DLL 劫持·代码签名证书滥用·DCSync-from-Windows（HTB-Hathor 实战沉淀）
    ├── field-ops-toolbox.md      # 实战工具箱（shell 稳定/传文件含批量投递/反弹矩阵/爆破与凭据破解/嗅探）
    ├── ssti-cms-incident-traceback.md # 模板注入型入侵溯源（畸形请求体探鉴权分层/未鉴权面反查攻击者产物/UNIXProcess 指纹/路径回显+公开静态目录下载 payload 原件/cmd-file 轮询后门/处置顺序）
    ├── binary-stack-overflow.md   # 二进制栈溢出基础（checksec→offset→ret2libc，CTF/靶场向）
    ├── selfmade-session-and-token-forging.md # 应用自造会话/令牌 → 无密码身份伪造（源码判据 / 会话 ID 枚举与会话文件读写 / JWT 自签与 HMAC key 编码陷阱 / 凭据猎取顺序）[HTB-Breadcrumbs 沉淀]
    ├── windows-webapp-foothold-to-local-admin.md # Windows+Apache/PHP 从 webshell 到本机管理员（先凭据后提权 / 本地监听与伪装服务识别 / 服务劫持的最后一公里 / UWP 数据定位 / SQLite WAL 三件套 / 杀软拦 payload 的对照定位与混淆绕过 / 判读纪律）[HTB-Breadcrumbs 沉淀]
    ├── windows-iis-sqli-to-system.md # Windows+IIS/PHP+MariaDB：SQLi 写文件落 webshell 与服务注册表 ACL→ImagePath 劫持提权（LOAD_FILE 读能力校准 / MariaDB 与 MySQL 的 secure_file_priv 语义相反 / IFNULL 十六进制替身 / 「页面报错≠动作失败」判读 / Potato 家族环境归因三查 / 服务上下文只跑 cmd 内建的对照判据 / loopback WinRM 用户名前缀坑）[HTB-Control 沉淀]
    ├── non-main-bundle-asset-discovery.md # 非主 bundle 资产发现（子应用 `/acms` `/manage`、第三方组件 `/ueditor`、后台 URL 表 `base/url.js`、内容/DOM/API JSON 里的资源 URL 二次挖掘；目录 404 ≠ 不存在、目录 200 后台首页也要抓 `url.js`；先找地图再打点）
    └── ueditor-components.md      # UEditor 富文本组件面（**免登录接口四连**：config 配置泄露 / listfile·listimage 目录枚举→内部文档泄露 / catchimage SSRF 盲打端口+内容落盘读取 / upload* 未授权上传；版本识别法、**本次未找到 RCE 路径**的源码级结论与扩展名白名单实测、经 WAF 公网亦可达）
```

## 每个 playbook 的统一结构

1. **触发信号**：什么现象路由到这里
2. **探测顺序**：从最无害到最有杀伤力的步骤
3. **payload 区**：每条 payload 必须标注出处（如 `SecLists/...`、`PayloadsAllTheThings/...`、具体 URL）；无出处不允许写入
4. **工具用法**：sqlmap/nuclei/ffuf 等的精确命令与参数
5. **证据要求**：什么才算"已确认"（必须能保存什么）；含**证据三件套** `baseline`（正常对照）/ `proof`（触发包）/ `verification`（独立二次触发）——缺 baseline 只能算候选

## 未建文件时的兜底

SKILL.md 硬约束 1 规定：路由到不存在的 playbook 时，必须**联网核实权威来源**（如 [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)、[SecLists](https://github.com/danielmiessler/SecLists)）后再测试，禁止凭记忆生成 payload。

## 可参考的开源资源（写 playbook 时取材）

### 取材自以下开源仓库

| 目录 | 内容 |
|---|---|
| [MyuriKanao/src-hunter-skill](https://github.com/MyuriKanao/src-hunter-skill) | 中文 SRC 导向，19 攻击类 playbook + 305 payload + 263 WAF 绕过 + 2887 H1 案例，与本 skill 结构最接近（**playbook 首选取材源**）|
| [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) | 71 个 `hunt-*` 技能（`hunt-sqli`/`hunt-ssrf`/`hunt-xss`…），681 披露报告模式，按类正文范本 |
| [SnailSploit/Claude-Red](https://github.com/SnailSploit/Claude-Red) | `Skills/web/` 下 16 个 `offensive-*`（sqli/ssrf/ssti/xxe/idor/waf-bypass…）+ AD/云/无线/移动/EXP 开发 |
| [elementalsouls/Claude-OSINT](https://github.com/elementalsouls/Claude-OSINT) | 9 个侦察/OSINT skill（90+ 侦察模块、48 密钥正则、80+ dorks），补 Phase 1/2 侦察 |
| [akashrpatil/awesome-offensive-security-skills](https://github.com/akashrpatil/awesome-offensive-security-skills) | 191+ skills 索引（`skills/` 下 bug-hunting / penetration-testing / red-teaming / ai-red-teaming / exploit-development 等类）|
| [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) | 官方 60+ 技能（防守+进攻，含 SSRF/访问控制/JWT 测试等）|
| [trailofbits/skills](https://github.com/trailofbits/skills) | 官方审计/RE 插件（c-review、constant-time、fp-check、yara 等），代码审计质量标杆 |

### 远程高 star 资源（未 clone，写 playbook 时按需联网核实）

| 仓库 | Star | 用途 |
|---|---|---|
| [shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty) | ~3.9k | 终端自动化 bug bounty，26 命令 + Web2/Web3 漏洞类 + 7-Question Gate 校验 |
| [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) | ~3.6k | 已 clone，见上 |
| [SnailSploit/Claude-Red](https://github.com/SnailSploit/Claude-Red) | ~2.9k | 已 clone，见上 |
| [elementalsouls/Claude-OSINT](https://github.com/elementalsouls/Claude-OSINT) | ~1.8k | 已 clone，见上 |
| [akashrpatil/awesome-offensive-security-skills](https://github.com/akashrpatil/awesome-offensive-security-skills) | 191+ | 已 clone，见上 |
| [0xGhostCAT/claude-ai-cyber-security-skills](https://github.com/0xGhostCAT/claude-ai-cyber-security-skills) | — | 30 skills + 60 工具，H1/Bugcrowd/Intigriti/Immunefi 平台化报告模板 |
| [Arenbai/SecSkills](https://github.com/Arenbai/SecSkills) | — | 中文 PTES 全流程，36 专项知识文件（19 类 Web 漏洞）|
| [wgpsec/AboutSecurity](https://github.com/wgpsec/AboutSecurity) | ~1.7k | 渗透知识库（AI 可执行格式）|
| [uphiago/recon-skills](https://github.com/uphiago/recon-skills) | ~1.2k | 侦察 + CORS/WordPress/云专项 |
| [26zl/cybersec-toolkit](https://github.com/26zl/cybersec-toolkit) | — | 670+ 工具一键安装 + 870+ agent skills（CTF/DFIR/红蓝）|
| [awesome-copilot/security-review](https://github.com/awesome-copilot/security-review) | ~36.5k | 代码安全审查（8 语言，SQLi/XSS/密钥/访问控制/弱加密），偏源码审计 |
| [trailofbits/skills](https://github.com/trailofbits/skills) | 官方 | 已 clone |

### 权威 payload 库（playbook 里标注出处时引用）

| 仓库 | 用途 |
|---|---|
| [swisskyrepo/PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | 逐类漏洞 payload 权威来源 |
| [danielmiessler/SecLists](https://github.com/danielmiessler/SecLists) | 字典（爆破/路径/fuzz）|
| [PortSwigger/Web Security Academy](https://portswigger.net/web-security) | 每类漏洞的探测方法论 |
| [HackTricks](https://book.hacktricks.xyz) | 漏洞利用与后渗透速查 |

> 本 skill 骨架借鉴 src-hunter-skill 的阶段化 checkpoint 模式与 Claude-Red 的按类拆分方式；playbook 从上述本地仓库取材后自行验证、精简，非整库复制。每条 payload 必须标注出处（见 `_template.md` 与 SKILL.md 硬约束 1）。
