# JS 逆向与前端加密流量（sign / 加密参数挡住改包时）

> 适用信号：请求里带 `sign`/`_sign`/`token`/加密后的 `password`/`data`，改任意一个参数服务端就返回签名错误或解密失败；靠 jsfinder/HaE 也提不出可打的明文接口。
> 目标只有一个：**把「不可测」变「可测」**——能自由改参、批量 fuzz、重放证明危害。
> 取材：本地 src-vuln-hunter（§13 工具链与 JS 逆向）蒸馏，工具/命令在其原始链路上有效，**未在本仓库实测的部分已标注**。

## 1. 决策点：什么时候值得逆

| 判据 | 结论 |
|---|---|
| key/iv/公钥硬编码在前端 JS 里 | **不用逆算法**——直接抄 key/iv 本地复算，AES 等于明文 |
| 能断点停住，作用域里能拿到 key/iv/明文 | 手动还原（Ctool / 在线复算 / `pycryptodome`） |
| 算法多重、混淆严重、还带浏览器指纹 | **jsrpc 调原站函数**，不硬刚 |
| 只有单站单接口被加密 | 先找**未加密旧接口**（`/v1/` 与 `/v2/` 并存时低版本常不校验）、其他端（小程序/APP/H5 常共用一套后端但校验粒度不同）；找不到再逆 |
| 同厂商多站点共用同一套加密 | 逆一次通吃一片，**这时才值得投入** |

**投入产出纪律**：逆向是成本最高的一环，先花 10 分钟确认「有没有别的入口能绕过签名」，再决定要不要逆。

## 2. 工具选型跟卡点走（不要全装）

原则：**被动优先于主动**。被动插件不改流量、不触发 WAF；主动扫描流量大、SRC 场景容易被打成告警。

| 卡点 | 工具 | 说明 |
|---|---|---|
| 找不到接口 | JsRouteScan / BurpJSLinkFinder / FindSomething（浏览器） | 从响应包正则提路由，可递归跑每层路径 |
| 找不到敏感信息 | HaE / Unexpected_information | 前者高亮变色（AKSK/swagger/shiro/身份证），后者提取 JS 路径/JWT/`rememberMe=deleteMe`；两者颜色会冲突，二选一为主 |
| 一堆 403/301/404 | BypassPro | 被动模式：流量出现 403/301/404/302 自动多姿势重放（如 `/;/admin/list`），返回 200/415/405 且页面相似度 <80% 报出 |
| 未授权接口普查 | APIKit | 指纹识别 GraphQL / OpenAPI-Swagger / Actuator / SOAP-WSDL / REST-WADL |
| 并发（限购/限领） | Turbo Intruder | 见 `race-conditions.md` |
| WAF 拦 burp 的 TLS 指纹 | burp-awesome-tls | 换真实浏览器 TLS 指纹 |
| WAF 拦 POST body | 分块传输插件 | 仅 POST 且后端支持 chunked 时自动加 `Transfer-Encoding: chunked` |
| 加密/编码转换 | u2c、Ctool（浏览器） | 改编码、加解密工具箱 |
| Python 系 burp 插件 | jython | 先装 jython 才能跑 python 插件的 burp |
| 指纹/蜜罐 | Heimdallr、Wappalyzer | 判目标是否真实业务 |

> 插件版本迭代很快，安装前核对 release 说明；**不要同时开多个主动扫描插件**，会把目标打成告警、也会把 burp 拖死。

## 3. 定位加密代码（断点调试）

1. DevTools → Sources，在「登录/提交」按钮的点击处理函数上下断点 → 点按钮触发。
2. 工具栏六个能力：继续到下一断点 / 跳过函数 / 进入函数 / 跳出函数 / 单步 / 停用全部断点。
3. 断住后**当前作用域内**的变量可以直接在 console 打印和调用（出作用域就失效）。
4. 找不到位置时全局搜索（Ctrl+Shift+F）关键词：`encrypt`、`encryptedData`、`setpublickey`、`signature`、`sign`、`nonce`、`timestamp`、`CryptoJS`、`JSEncrypt`。

## 4. 算法识别特征（决定「复算」还是「上 jsrpc」）

| 算法 | 判别特征 |
|---|---|
| AES | 对称；key/iv/密文长度必为 16 字节倍数；ECB 无 iv、CBC 有 iv；位数 = 字节数 × 8（16 字节 = 128 位）；同 key+iv+明文密文恒定，**密文每次都变说明 key/iv 随机生成** |
| DES / 3DES | 玩法同 AES，但按 8 字节分块；已被 AES 取代，老系统才见 |
| RSA | 非对称，公钥加密私钥解密；**只能加密小数据 → 塞超长字符串让它报错即可快速确认**；无 iv、有填充所以每次密文不同；前端常见 `setpublickey` 或 `-----BEGIN PUBLIC KEY-----` |
| Hash | 不可逆；MD5 = 32 位 hex，SHA1/256/384/512 长度递增；无 iv 但常加盐（盐拼前或拼后），只能爆破/彩虹表 |
| HMAC | 带密钥的 hash，**逆出 secret 才能伪造**；`sign` 多为此类 |
| 国密 | SM2（非对称，类 ECC）/ SM3（hash，类 SHA-256）/ SM4（对称，类 AES）；SM1/SM7 不公开。在线复算工具：lzltool.cn/SM3、toolhelper.cn/SymmetricEncryption/SM4 |

## 5. sign 机制还原

典型构造：`username + password + nonce + timestamp`（有时再拼一个固定盐）→ HMAC-SHA256(secret)。

- 改任一参数签名即失败 → 说明签名覆盖了该参数。
- 逆出**拼接顺序 + 分隔符 + secret** 后即可本地重算，改成可批量 fuzz 的明文请求。
- 只差 secret 时：先看 JS 里是否有明文 secret（`secret=`、`appKey=`、`salt=`），没有就搜同一厂商其他站点/小程序包。
- 复算验证：同一参数组合跑两次，签名必须一致（带 timestamp 则把时间戳也固定）。

## 6. jsrpc：直接把「不可测」变「可测」

思路：不还原算法，**在浏览器里注册一个方法，转发到本地 ws 服务**，再由 HTTP 调它 —— 加密永远由原站自己的函数完成。

1. 启动服务端：默认监听 `127.0.0.1:12080`，hook 连 `ws://127.0.0.1:12080/ws?group=<分组>`，调用走 `/go?group=&action=&param=`。**端口/路径随 JsRpc 版本变化**（未在本仓库实测），以 releases 里的 README 为准。
2. 找到加密函数（第 3 节）后，在页面 console 注入：

```js
var demo = new Hlclient("ws://127.0.0.1:12080/ws?group=test");
demo.regAction("password", function (resolve, param) {
  resolve(encrypt.encrypt(param));      // encrypt.encrypt 换成目标站真实函数
})
```

3. **关闭所有断点**（必须，断点会让页面卡住、ws 不连）。
4. 触发一次登录/提交，让 hook 连上服务端。
5. 调用：`http://127.0.0.1:12080/go?group=test&action=password&param=123456`，返回值即密文。

**全局注册法（遇事不决用这个，避免作用域问题）**：

```js
window.encryptest = function (password) { return encrypt.encrypt(password); };
var demo = new Hlclient("ws://127.0.0.1:12080/ws?group=site-a");
demo.regAction("encryptest", function (resolve, param) { resolve(window.encryptest(param)); })
```

- `group` 用来区分多个 hook 点（一个站多个加密入口时各起一组）。
- 想接进 burp 做全自动加解密，需要再加一层 mitmproxy 脚本（把 burp 的上游指到 mitmproxy，由脚本调 jsrpc）。

## 7. 拿到明文能力之后做什么（回到 Phase 3 主线）

**回链：能力通了之后，按漏洞类回到对应 playbook**，别把「能算出签名」当成产出——
`sqli.md`（改参后测注入）/ `xss.md` / `idor-authz.md`（对象 id 可遍历）/ `logic-flaws.md`（金额、数量、状态、验证码）/ `api-testing.md`（批量接口鉴权）/ `mass-assignment.md`（能加字段时）。

- 复现「改参数 → 业务结果变化」：金额、数量、状态、对象 id —— 这才是证据。
- 批量：把签名逻辑写进脚本/Intruder 上游，做 id 遍历、并发、字典 fuzz。
- 判据不变：**加密不是漏洞，加密被绕过后能改出什么才是**。只证明「能算出签名」不算 finding。

## 8. 合规边界

- jsrpc/断点只在**自己控制或已授权的会话**里用，注入的代码只影响本地浏览器。
- 逆向结论（key/iv/secret）属于测试过程材料：报告里给「可复算的证明」即可，不要附完整密钥与可直接复用的脚本。
- 不得把逆出的密钥用于其他站点或厂商的其他资产。

## 9. 速查

```
改包被 sign 拦 → ①找未加密旧接口 ②JS 里找 key/secret ③断点拿 key/iv 本地复算 ④jsrpc
AES  → 16 字节倍数，看 iv 有无，密文变=key/iv 随机
RSA  → 塞超长串报错即确认，公钥在前端
Hash → 长度判算法，加盐只能爆破
国密 → SM2/SM3/SM4 有在线复算站
```
