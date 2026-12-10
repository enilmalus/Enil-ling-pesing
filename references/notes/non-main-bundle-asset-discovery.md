# 非主 bundle 资产发现（子应用 / 第三方组件 / 后台 URL 表）

> 沉淀自 2026-12 七个授权站点实战（中药材门户、RuoYi 派生系统、SaaS 租户等，已脱敏）。
> **一句话：主 bundle 和业务 API 只是资产面的一部分。子应用、第三方组件、后台 URL 表、已抓内容里的资源 URL，是四个必须单独查的面。**

---

## 0. 为什么单独成篇

漏掉这四个面，会**同时**漏掉 RCE、越权、批量数据泄露：

- 某中药材门户的 `/acms/front/base/url.js` 一个文件里同时列着 `pdfUpload`（未认证上传 JSP → RCE，已复现）、`addUserInfo`（越权创建超管，外部报告；未完整复现）、`queryUserInfo`（匿名批量返回账号含密码哈希，已复现）。
- `/ueditor/upload/image/...` 早在 12-03 的自有证据（公开文章 API JSON 与 DOM dump）里；没有跟进，漏掉 catchimage SSRF 与 uploadfile 存储型 XSS。
- 根因不是“不知道这类漏洞”，而是**资产测绘缺口**：目录 404 就放弃、目录 200 也不跟进、只抓主 bundle、只提取 `<script src>`、不二次挖掘已抓内容。

---

## 1. 触发信号（命中任一，先读本 note）

| 信号 | 说明 |
|---|---|
| 页面/JS/API JSON/DOM 出现 `/acms/`、`/manage/`、`/admin/`、`/prod-api/`、`/dev-api/`、`/backend/`、`/console/` | 可能是独立前端子应用/后台管理端 |
| 出现 `/ueditor/`、`/ue/`、`/kindeditor/`、`/fckeditor/`、`/ewebeditor/`、`/tinymce/`、`/ckeditor/`、`/wangEditor/` | 第三方富文本/上传组件 |
| 出现 `base/url.js`、`url.js`、`api.js`、`config.js`、`*Manager.html`、`js/system/*.js` | 后台 API 地图 |
| 已抓页面/DOM/API JSON/备份/日志里有非业务 API 的绝对/相对 URL | **自有证据二次挖掘** |

---

## 2. 四个动作

### 2.1 子应用发现：目录 404 ≠ 不存在，目录 200 更要跟

不要只探 `/acms/`、`/acms/front/`——目录列表 404 很常见；但**目录 200 的后台首页更要跟进**（看 title、`<script src>`、`base/url.js`）。**必须试已知入口文件**：

```bash
for p in acms/ acms/login.html acms/index.html acms/front/ \
         acms/front/base/url.js acms/front/js/system/userManager.js \
         acms/front/userManager.html; do
  curl -sk -o /dev/null -w "%{http_code} %{size_download}  $p\n" "https://target/$p"
done
```

判据：响应体大小 + 特征串双判据；结论记快照时间。目录 404 时仍要继续试 `login.html`、`index.html`、`base/url.js`、`*Manager.html`。

### 2.2 第三方组件：路径出现即跟进

对所有产物跑组件路径正则，命中即按组件类型打对应控制器：

```bash
grep -rhoiE '/(ueditor|ue|kindeditor|fckeditor|ewebeditor|tinymce|ckeditor|wangeditor|simditor)/[^"'\'' <)]*' evidence/ | sort -u
```

| 组件 | 控制器示例 | 首测 |
|---|---|---|
| UEditor JSP | `/ueditor/jsp/controller.jsp` | `?action=config` |
| UEditor .NET | `/ueditor/net/controller.ashx` | `?action=config` |
| UEditor PHP | `/ueditor/php/controller.php` | `?action=config` |
| 其他编辑器 | `/kindeditor/` `/fckeditor/` 等目录 | 目录/配置探测 |

UEditor 命中后测 action 矩阵：`config` → `listfile`/`listimage` → `uploadfile`/`uploadimage` → `catchimage`。
> CKEditor 5 是纯客户端，没有标准 server controller；命中时看其 upload adapter/后端接口配置，不要按 UEditor 的 action 矩阵盲打。
**上传面纪律**：一个上传口需要业务 ID 而 500，不代表上传面关闭；同配置/同目录的兄弟口成组测；上传成功后测扩展名白名单、回读 `Content-Type`、上传目录是否解析脚本。

### 2.3 后台 URL 表：先拿地图，再打点

```bash
# 1) 拿地图
curl -sk "https://target/acms/front/base/url.js" | grep -E 'var .*Url.*=.*host'
# 2) 补参数/字段/分页格式
curl -sk "https://target/acms/front/userManager.html" | grep -oE 'src="[^"]+"'
curl -sk "https://target/acms/front/js/system/userManager.js" | grep -nE 'function |Url|roleId|deptId'
```

建立 **命名空间 × 动作** 矩阵：

- 命名空间：`content / user / role / dept / menu / log / system / task / upload`
- 动作：`queryAll / queryUserInfo / list / get / init / search / add / del / update`

每个**只读**端点先测“**无 Authorization + 空 body**”，再测最小 body（`{}` / form / Base64 JSON）：

```bash
curl -sk -X POST "https://target/<context>/user/queryUserInfo" \
  -H 'Content-Type: application/x-www-form-urlencoded' --data ''
```

> 示例中的 `<context>` 按实际上下文替换；有的应用返回 Base64(JSON)，有的返回原始 JSON，先判编码再解析。

用伪 token 做对照：**以对照组为准，不要预设**——若无效头 302/401、而无头返回业务错误/数据，说明该应用没有统一鉴权过滤器（省略 Authorization 即放行）。
有低权 token 时，再测同一端点的角色校验（低权能否读管理数据、能否授高 `roleId`）。

### 2.4 自有证据二次挖掘：内容 URL 也是资产

- 提取页面/DOM/API JSON/备份/日志中的 `<img src>`、`<a href>`、`src=`、`url` 字段。
- 组件与子应用路径经常**只出现在文章正文/富文本 HTML**里，不在主 bundle。
- 命中即回放到公网 origin，先 `config`/入口页，再决定是否深测。

---

## 3. 判据与坑

- **目录 404 ≠ 子应用不存在**：`/acms/` 404，但 `/acms/login.html` 200、`/acms/front/base/url.js` 200。
- **目录 200 ≠ 静态页**：`/acms/front/` 200，标题像后台系统（数据库系统），正文引用 `base/url.js`——这就是后台首页；应立即抓 `base/url.js` 与 `js/system/*.js`。
- **静态资源 404 ≠ 组件不存在**：可能只残留引用；以 `controller?action=config` 是否活为准。
- **一个上传口 500 ≠ 上传面关闭**：兄弟口可能只需一个 `upfile`/`pdfFile` 字段。
- **一个 API 地图可能同时暴露多条高危**：拿到地图先做只读矩阵，不要只挑一个端点深挖。
- **空 body + 无头是最便宜的探针**：不要默认所有接口都要 Base64/JSON 复杂体。
- 覆盖声明必须列：主站 / 子应用 / 组件 / 命名空间；不能写“基本覆盖”。

---

## 4. 实战依据（2026-12 七站，含会话证据）

- **某中药材门户（12-03）**：12-03 的会话（07:48:50）探过 `acms/`、`acms/front/`；当前复测 `/acms/` 404、**`/acms/front/` 200**（后台首页，引用 `base/url.js`），当时没有跟进；`/acms/login.html` 200、`/acms/front/base/url.js` 200 也都在。该文件有**上百条 URL 变量（含重复/别名）**，覆盖上传、用户、角色等端点；对应案例分别是未认证上传 JSP → RCE（已复现）、越权创建超管（外部报告，未完整复现）、匿名批量账号泄露（已复现）。同日只抓了主站 `base/url.js`，找到 `fileUpload` 后因 500 关闭上传面。
- **同一门户的 UEditor**：`/ueditor/upload/image/...` 早在 12-03 的公开文章 API JSON 与 DOM dump 里；未跟进。事后一条 `grep -ri ueditor` + `GET /ueditor/jsp/controller.jsp?action=config` 即暴露 catchimage SSRF 与 uploadfile 存储型 XSS。
- **事后自检**：同一门户 `/role/queryMenuInfo` 无凭据返回全量菜单；`/user/queryByDeptId` 的 `beforeSend` Authorization 被注释掉（匿名设计）。其余 6 个授权站点（RuoYi 派生 / SaaS 租户）同类矩阵均为 401/code 9，未发现匿名出口——说明这套检查成本低、能给出明确结论。

---

## 5. 一句话规则

**先找地图（`url.js` / `config` / 组件路径），再打点（无头 + 空 body）；目录 404 要试入口文件，目录 200 的后台首页更要抓 `url.js`——地图常常就在你已经抓到的内容里。**

---

## 6. 覆盖声明模板

- 子应用：已发现 [ ]，已抓入口/URL 表 [ ]
- 第三方组件：已发现 [ ]，config/action 矩阵 [ ]
- 后台命名空间：content / user / role / dept / menu / log / system / task 各自 [已测 / 未测 / N/A]
- 自有证据二次挖掘：组件路径 [ ]，内容 URL [ ]
