# 架构识别与按栈定向（5 分钟判栈 → 筛攻击面 → 选 payload）

> **为什么单独成篇**：同一个入口，栈不同则「能打的东西」完全不同——PHP 站上传拿 shell 是常规操作，JSP 站要靠上传+解析或反序列化，Python 站上传 `.py` 基本不执行。**判错栈 = 整轮用错字典与 payload**（拿 php 字典扫 .NET 站是最常见的浪费）。
> **不做的事**：本篇只做「识别 + 筛面 + 选 payload」，具体打法仍走对应 playbook；识别到框架/CVE 指纹**不等于有洞**（见 §7 误判）。

**取材来源**：本地 src-vuln-hunter（§18 架构识别与定向渗透）蒸馏；语言侧结论已按本仓库既有 playbook 校正，标注「未验证」的条目未在本仓库实测。

---

## 1. 触发信号

- 拿到一个新站点/一批新资产，还没决定「先打哪类洞」。
- 指纹混杂（反代/CDN/WAF 在前，看不出后端）。
- 上一轮用某类 payload 全线无反应，怀疑「不是这个栈的东西」。

## 2. 识别方法（按顺序，5 分钟内能收敛）

### 2.1 响应头

| 特征 | 推断 |
|---|---|
| `Server: Apache/2.4.x` + `X-Powered-By: PHP/7.x` | PHP |
| `Server: nginx` + `Set-Cookie: JSESSIONID=` | Java |
| `Server: nginx` + `X-Powered-By: Express` / `Set-Cookie: connect.sid=` | Node.js |
| `Set-Cookie: session=`（base64 签名形态 `eyJ...`） | Python（Flask） |
| `Server: Microsoft-IIS` + `X-Powered-By: ASP.NET` | .NET |
| `Server: Tengine` + `X-Powered-By: ThinkPHP` | PHP（ThinkPHP） |
| `Server: Cloudflare` / `Tengine` / `openresty` 单独出现 | **只是反代或 CDN**，后端未知，继续往下看 |

### 2.2 Cookie 名（比响应头可靠）

| Cookie | 推断 |
|---|---|
| `JSESSIONID` | Java（Tomcat/WebLogic/JBoss） |
| `PHPSESSID` | PHP |
| `connect.sid` / `express.sid` / `koa:sess` | Node.js |
| `session`（Flask 签名格式）+ `csrftoken`+`sessionid`（Django） | Python |
| `ASP.NET_SessionId` / `.ASPXAUTH` | .NET |
| `_rails_session` / `_session_id` | Ruby on Rails |
| `rememberMe=deleteMe` / `shiro_session` | Java + Shiro（**只说明用了 Shiro，不代表能打**） |
| `wordpress_logged_in_*` / `wp-settings-*` | PHP + WordPress |
| `ci_session` | PHP + CodeIgniter |

### 2.3 URL 后缀与固定路径

| 特征 | 推断 |
|---|---|
| `.do` / `.action` | Java（Struts 系） |
| `.jsp` / `.jspx` | Java |
| `.php` / `.php5` / `.phtml` | PHP |
| `.asp` / `.aspx` / `.ashx` / `.asmx` | .NET |
| `.rb` 或无后缀 + `authenticity_token` | Ruby |
| `/actuator/health` `/druid/index.html` `/swagger-ui.html` | Java（Spring Boot / Druid / Springfox） |
| `/wp-admin/` `/wp-json/` `/wp-content/` | WordPress |
| `/administrator/` | Joomla |
| `/phpmyadmin/` `/__debug__/` | PHP / Django Debug |

### 2.4 错误页（最不会说谎的一层）

| 报错片段 | 推断 |
|---|---|
| `org.apache.catalina` / `java.lang.NullPointerException` / `HTTP Status 500 -` | Java |
| `Whitelabel Error Page` | Spring Boot |
| `Traceback (most recent call last):` | Python |
| `Fatal error: Uncaught` / `Whoops!` | PHP / Laravel |
| `System.NullReferenceException` / `Server Error in '/' Application` | .NET |
| `at Object.<anonymous>` + `.js` 栈帧 | Node.js |
| `ActionController` | Rails |

### 2.5 前端框架（只说明前端，不说明后端）

`data-reactroot`=React、`ng-version`=Angular、`__NEXT_DATA__`=Next.js、`__NUXT__`=Nuxt、`window.__INITIAL_STATE__`=Vue SSR、`webpackJsonp`=webpack 打包。**React/Vue 前端可配任意后端**，不能据此判栈。

### 2.6 综合决策树

```
1. 响应头 Server / X-Powered-By ──有明确特征──→ 定栈
   ↓ 只有反代/CDN
2. Cookie 名 ──→ 定栈（优先级高于响应头）
   ↓ 无特征
3. URL 后缀 / 固定路径 ──→ 定栈
   ↓ RESTful 无后缀
4. 主动触发一个错误（类型不符的参数 / 不存在的深层路径）
   ↓ 看报错栈
5. 探框架专属路径（/actuator /wp-admin /__debug__ /phpmyadmin）
   ↓ 全无
6. 标记「未知栈」，用通用 payload 覆盖，不要赌单一栈
```

## 3. 攻击面筛选矩阵（判栈之后按此定优先级）

| 攻击面 | PHP | Java | Node.js | Python | .NET | Ruby | Go |
|---|---|---|---|---|---|---|---|
| 上传拿 shell | ⭐⭐⭐ | ⭐⭐（jsp/war + 解析） | ⭐（ejs/模板） | ⭐（.py 不执行，需模板/包含） | ⭐⭐⭐（aspx/ashx/asmx） | ⭐ | ⭐ |
| SQLi | ⭐⭐⭐ | ⭐⭐⭐（MyBatis `${}`） | ⭐⭐（NoSQL 为主） | ⭐⭐ | ⭐⭐⭐（SQL Server） | ⭐⭐ | ⭐⭐ |
| SSTI | ⭐（Smarty/Twig/Blade） | ⭐⭐（Velocity/FreeMarker） | ⭐⭐（ejs/pug/nunjucks） | ⭐⭐⭐（Jinja2） | ⭐ | ⭐⭐⭐（ERB） | ⭐⭐ |
| 反序列化 | ⭐⭐（`unserialize`） | ⭐⭐⭐（Shiro/fastjson/Jackson） | ⭐（原型链） | ⭐⭐⭐（`pickle`） | ⭐⭐⭐（ViewState/LosFormatter） | ⭐⭐（`Marshal`/`YAML.load`） | ⭐ |
| SSRF | ⭐⭐ | ⭐⭐⭐（gopher 打内网） | ⭐⭐⭐（默认无内网过滤） | ⭐⭐⭐（`file://` 好使） | ⭐⭐ | ⭐⭐ | ⭐⭐ |
| 命令执行 | ⭐⭐⭐ | ⭐ | ⭐⭐⭐（`child_process`） | ⭐⭐⭐ | ⭐ | ⭐ | ⭐⭐⭐ |
| XXE | ⭐⭐ | ⭐⭐⭐（默认解析器常开 DTD） | ⭐ | ⭐⭐（lxml） | ⭐⭐（`XmlDocument`） | ⭐ | ⭐ |
| JNDI / OGNL | ❌ | ⭐⭐⭐ | ❌ | ❌ | ❌ | ❌ | ❌ |
| 原型链污染 | ❌ | ❌ | ⭐⭐⭐ | ❌ | ❌ | ❌ | ❌ |
| 伪协议（php:// / data:// / phar://） | ⭐⭐⭐ | ❌ | ❌ | ⭐（`file://`） | ❌ | ❌ | ❌ |
| 弱类型比较（`0 == "abc"`） | ⭐⭐⭐ | ❌ | ⭐⭐（`==`/`===`） | ❌ | ❌ | ⭐ | ❌ |

⭐⭐⭐ = 该栈的重点面，优先测；⭐⭐ = 可测、概率中等；⭐ = 可测但少见；❌ = 不适用，别浪费轮次。

> 本节只给**顺序与判别信号**，不给 payload 清单——payload 一律去对应 playbook 取（`sqli` / `xss` / `ssrf` / `xxe` / `ssti` / `rce-deserialization` / `file-upload` / `path-traversal` / `prototype-pollution` / `nosql` / `oauth-jwt-saml`）。避免同一份 payload 在两个文件里各自漂移。

## 4. 按栈的探测顺序（判栈后直接照走）

**PHP**：上传（后缀 → `.htaccess`/`user.ini` → 图片马）→ SQLi（老站高发）→ 文件包含/伪协议 → `unserialize` → 命令执行 sink（`system`/`exec`/`passthru`/反引号）→ 弱类型比较绕过。

**Java**：`/actuator` `/druid` `/swagger` 未授权 → SQLi（MyBatis `${}` 拼接处）→ SSRF（`gopher://` 打 redis/mysql）→ 上传（jsp/war，配合解析或 manager）→ XXE（默认解析器）→ 反序列化指纹（Shiro `rememberMe`、fastjson `@type`、Jackson）→ Struts2 OGNL。

**Node.js**：原型链（`merge`/`extend`/`defaultsDeep` 是 sink）→ NoSQL 注入（`$ne`/`$gt`）→ SSRF（默认无内网过滤）→ 命令执行（`child_process.exec` 拼接）→ 模板注入（ejs/pug/nunjucks）→ express 静态目录配置错导致的路径穿越。

**.NET**：上传（`.aspx`/`.ashx`/`.asmx`；`asmx`/`soap` 后缀在部分 WAF 规则里覆盖较弱，属**经验判断、无统计**，值得优先试但别当结论）→ SQLi（SQL Server）→ 路径穿越（短文件名 `~1`、双重编码）→ XXE（`XmlDocument`）→ ViewState（有 `__VIEWSTATE` 才谈机器密钥/签名）。

**Python**：SSTI（Jinja2 `{{7*7}}` → `{{config}}` → 标准 subclasses 链）→ Debug 模式泄露（触发报错看栈/环境变量）→ `pickle` 反序列化 → SSRF（`file://`/`gopher://`）→ SQL（SQLAlchemy `text()` 拼接）→ 命令执行。

**Ruby**：ERB SSTI（`<%= 7*7 %>`）→ `Marshal.load`/`YAML.load` 反序列化 → ActiveRecord 字符串拼接注入 → SSRF。

**Go**：命令执行（`exec.Command` 拼接）→ 路径穿越（`filepath.Join` 不清 `..`，老版本）→ SQL 拼接 → SSRF → Go template 的 `{{.}}` 上下文泄露（**模板函数能否执行命令取决于注册的自定义函数表，`{{exec "id"}}` 这种写法不可当通例，未验证**）。

## 5. 工具与 payload 的对应

| 栈 | 反序列化工具 | 备注 |
|---|---|---|
| Java | ysoserial、shiro 利用工具、fastjson gadget | 需先确认版本/依赖，版本不匹配打不动 |
| .NET | ysoserial.net | ViewState 需机器密钥（多数从 `web.config` 泄露或已知默认值） |
| Python | 手写 `pickle` payload | `__reduce__` 构造 |
| 通用 | sqlmap / nuclei / ffuf | 判栈后再决定字典与模板，别反向用字典猜栈 |

## 6. 证据要求

- 判栈本身**不是 finding**：报告里可作为「环境说明」一句话，不得作为漏洞结论。
- 由判栈推出的探查结论同样要证据三件套（`baseline` 正常对照 / `proof` 触发包 / `verification` 独立二次触发），见 `_template.md` §6。
- 「该栈 × 该类洞已排除」要在交付物里写清**判据**（哪个 payload、什么响应、为什么不成立），否则只能写「未探尽」。

## 7. 常见误判（判栈特有）

| 误判 | 真相 |
|---|---|
| 见 `.js` 结论是 Node.js | 前端静态资源与后端无关 |
| `Server: nginx` → Linux+PHP | nginx 常作反代，后端可能是 Java/Python/.NET |
| React/Vue → Node.js | 前端框架可配任意后端 |
| 只有 `JSESSIONID` 就断定 Java | 少数框架会模拟该 cookie 名；**至少再要一个独立特征**（后缀/错误页/固定路径） |
| 识别到 Shiro/fastjson/Log4j 指纹就当有洞 | 指纹只说明「用了」，能否打要看版本、密钥、依赖链；且**nday 复现本身不是原创发现**——能否提交取决于平台规则（部分只收原创，部分收通用型 nday），别把「版本命中」当产出 |
| 判栈后只按矩阵打一类 | 矩阵是「优先级」不是「穷举表」；同一入口多栈特征（反代后多后端）要分别探 |

## 8. 合规边界

- 判栈阶段一律只读：`curl -I`、错误页触发（一条畸形参数即可）、固定路径 GET。**不得**用会写数据的方式探测。
- 指纹统计与批量判栈（同厂商多站点）只做识别，不做批量利用；批量利用等于批量未授权测试，需单独确认授权。
