# Enil Ling Pesing

**中文** · [English](README.md)

渗透测试 / 安全研究 / 漏洞发现全流程 Agent Skill。

> ⚠️ **仅限授权测试使用**：本 skill 用于内部渗透项目、SRC/众测平台、CTF、自建靶场，或书面授权的第三方资产。使用者须对目标拥有合法测试授权，并遵守当地法律与平台规则。作者不对任何滥用行为承担责任。

## 功能

- **阶段 checkpoint 工作流**：每阶段有 MUST 输出，未通过不得进入下一阶段
- **31 类漏洞 playbook**：SQLi / XSS / SSRF / IDOR / RCE / 反序列化 / XXE / SSTI / 逻辑漏洞 / OAuth-JWT-SAML / GraphQL / 竞态 / 请求走私 / WAF 绕过 / API 测试 / 未授权访问 / 信息泄露 / 路径遍历 / CSRF-开放重定向 / CORS-Host 头 / NoSQL / LLM 提示注入 / 移动-IoT / 云 / CSV-Excel 公式注入 / WebSocket（CSWSH） / 原型污染 / LDAP-XPath 注入 / 批量赋值 / 编码与字符集边界 / 认证前可达面
- **反幻觉硬约束**：payload 必须出自 references / 工具输出 / 联网核实来源，禁止凭记忆生成；无证据不下结论
- **国产 SRC 字典**：致远 / 通达 / 泛微 / 用友 / 金蝶 / 蓝凌等 OA 指纹、默认凭据、高频参数
- **架构判栈与按栈定向**：五层指纹（响应头/Cookie/后缀/错误页/前端）→ 7 语言 × 9 类攻击面矩阵；判错栈等于整轮用错 payload
- **信号驱动反射表**：功能点 → 第一反应测什么、现象 → 假设 → 立刻做什么、卡住 → 转向（含单点 2 小时 / 单站 1 天时间盒）+ 14 条小洞链式扩大
- **误判判定决策树**：签名缺失 / 接口名推测 / 服务端发请求 ≠ SSRF / 用户自定义字段 / 自动化命中，附「水洞」降级清单，压住误报不进报告
- **JS 逆向与加密流量**：值不值得逆的判据、按卡点选 Burp 插件、断点定位、AES/DES/RSA/Hash/国密判别、`sign` 还原、jsrpc 直接调原站加密函数
- **EDU SRC / CNVD**：行业结构打法、通用漏洞的「通用」判定与案例数取证口径、以合规前置开篇的批量作业流程
- **并行编排**：≥2 个单元可独立推进时，子代理在统一配额 / 状态分区 / 隔离矩阵下并行，主进程汇总回执、裁决冲突并独占最终报告；爆破、竞态、时间盲注与写入型探针一律串行

## 安装

```bash
git clone https://github.com/enilmalus/Enil-ling-pesing.git
ln -s "$(pwd)/Enil-ling-pesing" ~/.claude/skills/enil-ling-pesing
```

重启 Claude Code 会话后生效。

## 使用

命中任一即触发：

- "渗透测试 / 红队 / 攻防演练 / 安全评估 / 漏洞挖掘 / 靶场"
- "SRC 挖洞 / 漏洞赏金 / bug bounty / 众测"
- "安全研究 / 漏洞复现 / CVE 分析"
- 直接给出目标域名 / IP / API / APP 要求测试

## 目录结构

```
├── SKILL.md               # 主流程：六阶段 + 路由表 + 硬约束
└── references/
    ├── playbooks/         # 31 类漏洞 playbook + arch-detect（架构判栈）
    ├── notes/             # 实战方法论笔记（AD 域、提权、国产 CMS 与管理端越权、入侵溯源、.NET 客户端逆向、工具箱、二进制）
    ├── dictionaries/      # 国产指纹 / 默认凭据 / 高频参数
    └── templates/         # 报告 / 状态外化模板
```

## 取材来源

playbook 内容改编参考（详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）：

- [MyuriKanao/src-hunter-skill](https://github.com/MyuriKanao/src-hunter-skill)
- [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
- [SnailSploit/Claude-Red](https://github.com/SnailSploit/Claude-Red)
- 以及 PayloadsAllTheThings / SecLists / PortSwigger / HackTricks 等权威公开源

## License

[MIT](LICENSE)
