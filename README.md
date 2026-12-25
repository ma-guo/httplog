# Httplog

通用的本地中间人（MITM）抓包工具：把任意客户端的 **HTTP / HTTPS / WebSocket** 流量按域名规则记录下来，做敏感字段脱敏、实时展示，并导出 JSONL / HAR。

使用 **Go + [MyGo](https://github.com/egoist/mygo)** 桌面框架，抓包内核是
[`go-mitmproxy`](https://github.com/lqqyt2423/go-mitmproxy)，界面为原生 HTML/CSS/JS。

---

## 功能

| 能力 | 说明 |
|---|---|
| 规则抓包 | 域名（支持 `*.example.com`）、URL 包含/排除、请求方法白名单 |
| 完整记录 | 请求/响应头、Body、状态码、耗时、大小、WebSocket 双向消息 |
| 脱敏 | JSON / form / query / header 中的 token、cookie、手机号等字段掩码 |
| 落盘 | 按天写 `ec-YYYY-MM-DD-<uid>-<timestamp>.jsonl`（uid 为设备指纹派生的 8 位标识，timestamp 为 Unix 毫秒），单文件超过 5 MB 创建新时间戳文件，内存列表 + 归档 |
| 导出 | HAR 1.2（可直接给 Chrome DevTools / Charles 看）、JSONL |
| 实时界面 | 请求列表增量更新，详情分标签页查看 |
| P1 监听地址 | 可只监听 `127.0.0.1`，也可监听 `0.0.0.0` 供手机/其他电脑接入 |
| P2 系统代理接管 | 一键把操作系统 HTTP/HTTPS 代理指向本应用；退出时自动恢复原设置 |
| 单端口双协议 | 同一个端口自动识别 HTTP 代理与 SOCKS5。只能填 `host:port`、默认按 SOCKS5 连接的程序（如 EC 的 WebSocket 通道）也能走代理并被抓到 |
| P3 CA 分发 | 内置 CA 下载页（默认 `:8898`）和 PAC 文件；一键安装本机受信任根证书 |
| P4 SOCKS5 | 可选的 SOCKS5 入口，TLS 仍经本地 HTTP 代理解密，因此照样能记录 |
| 状态栏常驻 | 启动后在菜单栏 / 通知区保留图标：运行时绿色、停止时灰色；右键可显示界面、启停代理、退出程序 |
| 后台运行 | 关闭窗口默认只隐藏界面，代理继续运行；设置页「运行方式 → 退出不结束进程」可关闭 |
| 大列表 | 内存环形缓冲 + 分页渲染，十万级记录仍可流畅翻页；设置页可生成 10 万条测试数据验证 |
| 运行日志 | 请求异常与后台事件写入 `httplog.log`，达到 1 MB 自动删除重写，设置页一键打开日志目录 |

> 规则只决定「是否记录」，**不会拦截转发**。不匹配的流量原样通过。

---

## 快速开始

要求 Go 1.22+（本项目在 Go 1.27 下开发）。

```bash
cd goapp
go build -o httplog .
./httplog
```

首次启动会自动在 `127.0.0.1:8899` 启动代理，配置文件写入：

| 平台 | 配置路径 |
|---|---|
| macOS | `~/Library/Application Support/httplog/config.json` |
| Windows | `%AppData%\httplog\config.json` |
| Linux | `~/.config/httplog/config.json` |

默认输出目录：`~/Httplog/captures/`。CA 目录按平台初始化，可在设置页「证书与接入 → 切换位置」修改：

| 平台 | 默认 CA 目录 |
|---|---|
| macOS | `~/Library/Application Support/httplog/ca` |
| Windows | `%AppData%\httplog\ca` |
| Linux | `~/.config/httplog/ca` |

顶栏 **「设置」** 集中管理：代理端口、监听地址、系统代理接管、SOCKS5 / CA 下载页开关、CA 证书安装、捕获规则（域名 / URL 包含排除 / 方法 / Body 上限）与脱敏字段。开关类改动即时保存，端口 / 监听地址 / SOCKS / CA 页在下次启动代理时生效。设置页底部的 **「导出设置 / 导入设置」** 可把全部配置保存为 YAML 文件，或用 YAML 文件替换当前配置（端口等监听项在重启代理后生效）。

---

## 接上目标客户端

### 1. 信任 CA

打开顶栏 **「设置」** → 点 **「安装 CA 证书」**：

- macOS：`security add-trusted-cert` 写入登录钥匙串（会弹管理员授权）
- Windows：`certutil` 写入 `Cert:\LocalMachine\Root`（UAC）
- Linux：更新系统 CA 存储（需要 root）

只装到「个人」证书库不够，Chromium/Node 都不认。

### 2. 让流量走代理

**方式 A：系统代理接管（推荐）**

点顶栏「设置」→ 勾选「接管系统代理」。应用会：

1. 快照当前每个网络服务的代理设置；
2. 把 HTTP/HTTPS 代理改成 `127.0.0.1:8899`；
3. 退出应用或停止代理时恢复快照（包括崩溃后的下次启动恢复）。

macOS / Windows 修改系统代理需要管理员授权；首次接管和恢复时各弹一次，改端口后重新接管会再次弹窗。

**方式 B：目标程序命令行**

```bash
# macOS
"/Applications/<目标程序>.app/Contents/MacOS/<目标程序>" \
  --proxy-server=127.0.0.1:8899 --disable-quic

# Windows PowerShell
& "C:\Program Files\<目标程序>\<目标程序>.exe" --proxy-server=127.0.0.1:8899 --disable-quic
```

`--disable-quic` 必加：Chromium 默认不会用用户安装的 CA 完成 QUIC 握手。

**方式 C：SOCKS5**

勾选「启用 SOCKS5 入口」（默认 `1080`）。HTTPS 会经本地 HTTP 代理的 CONNECT 隧道转发，仍然解密记录；明文 HTTP 也走本地代理，因此同样能抓。

> 主代理端口本身就同时支持 HTTP 和 SOCKS5（按首个字节自动识别），所以把程序里的代理写成 `127.0.0.1:8899` 后，即使该程序按 SOCKS5 连接也能正常工作，不需要额外开启 SOCKS5 入口。运行日志里出现「检测到 SOCKS5 客户端」即表示走了这条路径。

**不解密主机（`mitmBypassHosts`）**

配置项 `mitmBypassHosts` 默认是 `["im1.ecqun.com", "*.ecqun.com"]`，这些主机的连接**始终按原始 TCP 直通**（TLS 端到端），不会被中间人解密、也不会出现在记录列表里。

原因：EC 的登录 / 消息通道（`data_center.dll` 内的 rustls）使用自带的根证书库，解密后它会直接报「网络连不上」。直通后 EC 用真实证书完成握手，登录和消息恢复正常；运行日志会写一行 `直通 im1.ecqun.com:443：已配置为不解密该主机`。HTTP API（`*.workec.com`）不受影响，照常解密记录。把该项设为空数组 `[]` 可关闭直通；加回 `*.ecqun.com` 可恢复。该配置在设置页没有输入框，可在配置文件中修改，或在导入 / 导出 YAML 中调整。

### 3. 手机 / 其他电脑

1. 勾选「允许局域网设备连接（0.0.0.0）」；
2. 用手机浏览器打开界面显示的 **CA 下载页**（如 `http://192.168.1.20:8898/`），下载并信任证书；
3. 把手机 Wi-Fi 的 HTTP/HTTPS 代理指向 `192.168.1.20:8899`，或用 PAC 地址。

Android 7+ 默认不信任用户证书，App 内抓包可能需要 network security config 或 root；iOS 需在「通用 → 关于本机 → 证书信任设置」里手动开启完全信任。

### 4. 不走系统代理的运行时

Node 自带 CA 集，需要（`<CA 目录>` 用设置页显示的路径）：

```bash
export NODE_EXTRA_CA_CERTS="<CA 目录>/certs/ca.pem"
export HTTPS_PROXY=http://127.0.0.1:8899
```

Python：`REQUESTS_CA_BUNDLE=<CA 目录>/certs/ca.pem`。
Java：`-Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=8899`，并把 CA 导入 JKS。

---

## 规则语义

- **只记录这些域名**：精确匹配、`*.qq.com` 匹配子域名（含裸域），单独只填 `*` 匹配所有域名。留空 = 不限制。
- **URL 包含**：命中任一即记录；留空 = 不限制。
- **URL 排除**：命中任一即丢弃，**优先于包含**；默认排除图片/字体/视频。
- **请求方法**：白名单，默认 GET/POST/PUT/PATCH/DELETE。
- **Body 上限**：超过按字节截断；超过内核 20MB 的流式响应不进入记录。
- **脱敏**：命中字段值变成 `abcd***(16)`；`Bearer xxx` 保留前缀。默认字段包括
  `token / authorization / cookie / password / mobile / phone / idcard / sign` 等，可在「设置 → 敏感字段」中增删。

---

## 输出

- `~/Httplog/captures/ec-YYYY-MM-DD-<uid>-<timestamp>.jsonl`：每行一条完整记录。`uid` 是由设备指纹经 SHA-256 派生的 8 位十六进制标识，`timestamp` 是创建文件时的 Unix 毫秒时间戳；单文件写到 5 MB 会创建新的时间戳文件，避免日志文件过大。旧版本生成的 `ec-YYYY-MM-DD.jsonl` 归档仍可被识别和上报。
- 界面「导出 JSONL / HAR」会把当前内存中的记录写到同目录，并返回文件路径。
- HAR 为 1.2 格式，含请求/响应头、Body、耗时、WebSocket 作为普通记录（消息在 `wsMessages` 字段）。

记录字段：`id / uuid / ts / kind / method / url / host / path / status / statusText /
httpVersion / durationMs / reqHeaders / respHeaders / reqBody / respBody / reqSize / respSize /
error / redacted / wsMessages`。

---

## 日志上报与 Webhook

设置页「日志上报」把按天归档发到远程收集端：

- **触发规则**：距上次上报达到「每 N 分钟」**或**待上报日志达到「N MB」，任一先满足即上报一次。
- **状态展示**：设置页显示当前日志文件总大小、下次上报倒计时，并提供「上报日志记录」入口查看每次达到时间/大小条件或手动上报的过程记录（上报时间、触发条件、文件名与大小、上报结果、上报耗时）；上报开始时先写入「上报中」记录，结束后更新为「成功」或「失败」并记录耗时（按整数显示为 ms / s）；记录保存在配置目录 `upload-history.jsonl`，最多保留最新 5000 条，列表每页显示 50 条，可确认后清除单条或全部记录，清除记录不会删除本地待上报日志。
- **请求方法过滤**：设置页「上报的请求方法」勾选支持的方法（GET / POST / PUT / PATCH / DELETE / HEAD / OPTIONS / WS），只有选中方法的记录会被写入上传文件；未选中的记录仍保留在本地抓包列表中，但不会发送给收集端。仅含未选中方法的归档在下次上报时直接清理，不发起 HTTP 请求。
- **包含路径过滤**：设置页「包含路径」一行一个路径，留空表示不限制；采用包含匹配，配置 `/api` 时 `/api/foo`、`/v2/api/bar` 都命中，命中任一即上报。方法与路径需同时满足。
- **请求**：`POST <地址>`，`multipart/form-data`，字段 `files`（可重复）；认证信息以 `Authorization: Bearer <token>` 发送。
- **删除条件**：必须同时满足 HTTP 2xx **且**响应体是 `success` 字符串（纯文本 `success` 或 JSON `{"success":"success"}`）。只有确认成功后才删除本地日志；任何其它响应都会保留文件等待下次重试，避免上报未接收却丢数据。
- **立即上报**：手动触发一次，忽略时间/大小阈值。上报期间按钮显示转圈动画。
- **请求超时**：默认 300 秒，可在设置页调整；覆盖整次 POST（上传请求体 + 等待服务端响应）。
- **接收端**：仓库自带 `server/`（Go，YAML 配置端口 / Bearer token / 保存目录，自动处理重名文件），部署方式见 `server/README.md`。

「Webhook 推送」在每条命中记录完成后向 Hook 地址 POST：

```json
{
  "curl": "curl -X POST 'https://api.example.com/order' \\\n  -H 'content-type: application/json' \\\n  --data-raw '{\"id\":7}'",
  "data": "{\"id\":7,\"ok\":true}",
  "header": { "content-type": "application/json" }
}
```

`curl` 是可重放的请求参数，`data` 是响应内容，`header` 是响应头。推送为「发出即忘」：不等待也不校验 Hook 返回，慢接口或失败不会拖住抓包流程；认证信息同样支持 `Authorization: Bearer <token>`。

---

## 开发

```bash
cd goapp
go test ./...          # 规则、脱敏、存储、MITM、SOCKS、系统代理、配置
go test ./... -race
go vet ./...
```

测试覆盖：

- HTTPS 经 CONNECT 中间人解密并记录请求/响应 Body
- 明文 HTTP、非匹配流量正常转发且不记录
- WebSocket（`wss://` 完整 URL 与消息；`ws://` 隧道只有主机信息）
- JSON / form / query / header 脱敏
- JSONL 归档、WebSocket 增量 upsert、HAR 1.2 结构
- SOCKS5 明文与 TLS 隧道、直连回退
- 系统代理快照/恢复/崩溃恢复（使用 fake 平台层）
- 配置合并、端口校验、监听地址归一化

### 目录结构

```
goapp/
  main.go              MyGo 入口：绑定服务、事件、退出时恢复系统代理
  frontend/            界面（原生 HTML/CSS/JS，无构建步骤）
  internal/
    app/               生命周期编排（代理、系统代理、CA 页、SOCKS）
    config/            配置默认值、合并、持久化
    model/             Record / Status / Query 等 JSON 模型
    rules/             域名/方法/URL 规则匹配
    redact/            脱敏
    store/             内存环形列表 + JSONL + HAR
    mitm/              go-mitmproxy Addon：过滤、Body、WebSocket、CA
    sysproxy/          macOS / Windows / Linux 系统代理接管与恢复
    installca/         各平台安装受信任根证书
    caserver/          CA 下载页、/ca.pem、/proxy.pac、/health
    socks/             SOCKS5 入口（TLS/HTTP 经本地代理）
server/                日志上报接收服务（可独立部署）
```

### 实现要点

- 前端通过 `window.mygo.call("Recorder.<Method>", …)` 调 Go，`mygo.on("flow:new" | "proxy:status" | "flows:cleared")` 收事件；不依赖 TS 客户端生成。
- 列表按 `id` 增量插入/更新，有筛选时改为防抖整页刷新。
- 系统代理在 `OnBeforeQuit` 中恢复；失败会阻止退出并提示，避免机器断网。
- 崩溃恢复：系统代理状态快照写在配置目录的 `system-proxy.json`，下次启动先尝试恢复。
- SOCKS5 对 TLS 使用本地 HTTP 代理 CONNECT 隧道，对明文 HTTP 重写为绝对 URI 转发，保证两种流量都能被记录。
- `VerifyUpstream` 默认关闭：源站自签/过期证书也能转发抓包；需要严格校验时在配置里打开。

---

## 常见问题

**Q：列表没有请求**
A：确认目标流量确实走了代理（系统代理是否被应用自身的 `setProxy` 覆盖）、域名白名单是否过窄、方法是否在白名单。

**Q：有连接但 TLS 报错 / 没有明文**
A：CA 没装到受信任根、装完没重启目标程序、或客户端用了 QUIC（加 `--disable-quic`）。证书固定（pinning）无法通过本工具绕过。

**Q：退出时提示无法还原系统代理**
A：说明管理员授权被拒绝。应用会保持代理运行以免断网；重新退出并在弹窗中允许，或在系统设置里手动关闭代理。

**Q：手机连不上 / 装了 CA 仍报错**
A：确认已勾选「允许局域网设备连接」，防火墙放行端口；Android 7+ 的 App 可能不信任用户证书。

**Q：抓到了但重放 401/403**
A：请求带 `sign` / `timestamp` / `nonce` 等时效签名，不能原样重放。

**Q：通话/音视频抓不到**
A：SIP/RTP 走 UDP，本工具只处理 HTTP(S)/WebSocket。

**Q：列表里有十万条记录会卡吗**
A：不会整表渲染：内存是环形缓冲，界面每次只取 200 条分页展示，翻页按需加载。设置页「调试」可生成 10 万条数据自测。

**Q：程序出问题去哪里看日志**
A：设置页「运行日志」点「打开日志文件夹」，查看 `httplog.log`；请求异常、代理启停和退出流程都会写进去。
