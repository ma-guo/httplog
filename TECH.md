# 让目标程序接入抓包（MyGo 版）

Httplog 只在本地起代理，**不会主动改写目标程序的网络栈**。要让目标程序被记录，需要两件事：

1. 让它的流量**走本应用**；
2. 让它**信任本应用的 CA**（仅 HTTPS / WSS 需要）。

代理默认监听 `127.0.0.1:8899`，CA 下载页 `127.0.0.1:8898`。

---

## 第 1 步：启动

```bash
cd goapp
go build -o httplog .
./httplog
```

界面顶栏显示「代理运行中 127.0.0.1:8899」即可。终端确认：

```bash
lsof -nP -iTCP:8899 -sTCP:LISTEN
lsof -nP -iTCP:8898 -sTCP:LISTEN   # CA 下载页
```

在界面里改过端口时，以界面显示为准。

启动后菜单栏 / 通知区会出现 Httplog 图标：代理运行时为绿色，停止时为灰色。关闭窗口不会结束进程，代理继续在后台运行；点击图标可「显示界面 / 开始代理 / 停止代理 / 退出程序」。若希望关闭窗口即退出，在「设置 → 运行方式」取消勾选「退出不结束进程」。

---

## 第 2 步：安装 CA

打开顶栏 **「设置」** → 点 **「安装 CA 证书」**：

| 平台 | 实际动作 |
|---|---|
| macOS | `security add-trusted-cert -r trustRoot` 写入登录钥匙串 |
| Windows | `certutil -addstore -f Root`（UAC 提权） |
| Linux | 写入 `/usr/local/share/ca-certificates` 并 `update-ca-certificates` |

手动等价命令（macOS）：

```bash
security add-trusted-cert -r trustRoot \
  -k ~/Library/Keychains/login.keychain-db \
  <CA 目录>/certs/ca.pem
```

检查：

```bash
security find-certificate -c NodeMITMProxyCA \
  ~/Library/Keychains/login.keychain-db
```

装完后**完全退出目标程序再重开**（Chromium 会缓存证书状态）。

> CA 由 `go-mitmproxy` 按主机动态签发，根证书固定为
> `<sslCaDir>/mitmproxy-ca-cert.pem`，应用会复制一份到
> `<sslCaDir>/certs/ca.pem` 供界面和下载页使用。

---

## 第 3 步：让流量走代理

### 方式 A：系统代理接管（P2）

打开顶栏 **「设置」** → 勾选 **「接管系统代理」**。行为：

1. 读取当前所有网络服务的 HTTP/HTTPS 代理并保存快照到
   `<配置目录>/system-proxy.json`；
2. 把 HTTP 与 HTTPS 代理设为 `127.0.0.1:8899`（开启「允许局域网设备连接」时仍写回环地址，保证本机可用）；
3. 停止代理或退出应用时恢复快照；
4. 若上次异常退出留下接管状态，下次启动会先恢复。

各平台实现：

| 平台 | 机制 |
|---|---|
| macOS | `networksetup -listallnetworkservices` + `-setwebproxy` / `-setsecurewebproxy`，通过 `osascript` 提权 |
| Windows | 注册表 `HKCU\...\Internet Settings` + `InternetSetOption` 刷新 WinINET |
| Linux | `gsettings set org.gnome.system.proxy ...` |

> 退出时若恢复失败，应用会**阻止退出**并提示，避免整台机器断网。此时在系统设置里手动关闭代理即可。

### 方式 B：目标程序命令行

Chromium / Electron 应用：

```bash
# macOS
"/Applications/<目标程序>.app/Contents/MacOS/<目标程序>" \
  --proxy-server=127.0.0.1:8899 --disable-quic

# Windows PowerShell
& "C:\Program Files\<目标程序>\<目标程序>.exe" --proxy-server=127.0.0.1:8899 --disable-quic
```

- `--proxy-server`：优先级最高，能覆盖代码里的 `session.setProxy()`。
- `--disable-quic`：必加。Chromium 不会用用户安装的 CA 完成 QUIC 握手，不关掉 HTTPS 一条都解不出来。
- 先确保没有残留旧进程，否则新参数不生效。

### 方式 C：SOCKS5（P4）

勾选 **「启用 SOCKS5 入口」**（默认 `1080`）：

```bash
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

实现细节：

- **TLS / WSS**：通过本地 HTTP 代理的 `CONNECT` 隧道转发，因此仍然中间人解密并记录；
- **明文 HTTP**：重写为绝对 URI 交给本地代理，同样记录；
- **其他协议**：直连回退，不记录。

> 透明代理字段（`transparentEnabled` / `transparentPort`）已保留，但需要 root 的
> pf/iptables 重定向助手，本版本不启动。

### 方式 D：手机 / 另一台电脑

1. 勾选 **「允许局域网设备连接（0.0.0.0）」**；
2. 界面会显示局域网 CA 地址，例如 `http://192.168.1.20:8898/`；
3. 手机浏览器打开该地址，下载并安装 CA；
4. Wi-Fi 设置里把 HTTP/HTTPS 代理指向 `192.168.1.20:8899`，或填写界面显示的 PAC 地址
   `http://192.168.1.20:8898/proxy.pac`。

注意：

- iOS 安装描述文件后还要到「通用 → 关于本机 → 证书信任设置」开启完全信任；
- Android 7+ 不信任用户证书给 App 用，需要 network security config 或 root；
- 防火墙需放行 8899 / 8898。

### 方式 E：Node / Python / Java 等自带 CA 的运行时

Node：

```bash
export NODE_EXTRA_CA_CERTS="<CA 目录>/certs/ca.pem"
export HTTPS_PROXY=http://127.0.0.1:8899
```

- `axios` / `request` 读 `HTTPS_PROXY`；
- Node 原生 `fetch`（undici）默认不读，需要 `NODE_USE_ENV_PROXY=1` 或显式 `ProxyAgent`；
- `ws` 需要显式传 `agent`。

Python：

```bash
export REQUESTS_CA_BUNDLE="<CA 目录>/certs/ca.pem"
export HTTPS_PROXY=http://127.0.0.1:8899
```

Java：

```bash
-Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=8899
keytool -importcert -alias httplog -file "<CA 目录>/certs/ca.pem" \
  -keystore "$JAVA_HOME/lib/security/cacerts"
```

---

## 第 4 步：检查捕获规则

默认规则（在「设置 → 捕获规则」中修改并「保存规则」）：

| 规则 | 默认值 | 说明 |
|---|---|---|
| 只记录这些域名 | 空 | 精确、`*.qq.com` 匹配子域名、`*` 匹配全部；空 = 全部记录 |
| URL 包含 | 空 | 命中任一即记录 |
| URL 排除 | 图片/字体/视频后缀 | 排除优先于包含 |
| 方法白名单 | GET/POST/PUT/PATCH/DELETE | 不含 OPTIONS/HEAD |
| Body 上限 | 256 KB | 超出截断 |
| 脱敏 | 开启 | 默认字段见配置 `redactKeys` |

> 规则只影响「是否记录」，不影响转发。配置改动会即时生效；改端口 / 监听地址 /
> SOCKS / CA 页开关会重启监听，系统代理接管会自动重新应用。

---

## 第 5 步：验证与排查

让目标程序操作一下（登录、点列表），列表应实时出现请求；点某一行会从右侧展开详情（请求/响应头、Body、WebSocket 消息），点「关闭」或按 `Esc` 收起，列表即恢复全宽；工具栏「导出 ▾」可导出 JSONL / HAR 或打开输出目录。

| 现象 | 排查 |
|---|---|
| 列表一条都没有 | 没走代理（应用自带 `setProxy` / 命令没生效 / 旧进程残留）；域名白名单过窄；方法不在白名单 |
| 有连接但 TLS Alert、无明文 | CA 没装到受信任根；装完没重启目标程序；没加 `--disable-quic` |
| Node 报 `self signed certificate` | 没设 `NODE_EXTRA_CA_CERTS` |
| 只有部分接口缺失 | URL 命中排除规则；方法不在白名单；走了 UDP / QUIC；超过 20MB 的流式响应 |
| 系统代理开关报权限错误 | 管理员授权被拒绝；重新操作并在弹窗允许 |
| 退出后断网 | 恢复失败被阻止退出；在系统设置里手动关闭代理，或删除 `system-proxy.json` 后重启应用 |
| WebSocket 列表里 URL 只有主机 | 明文 `ws://` 经 CONNECT 隧道，内核只暴露 CONNECT 请求；`wss://` 有完整路径（消息仍完整记录） |
| 手机连不上 | 没勾选 0.0.0.0；防火墙；Android 7+ 证书限制 |
| 抓到但重放 401/403 | 请求带 `sign` / `timestamp` / `nonce` 等时效签名，不能原样重放 |
| 通话/音视频没有 | SIP/RTP 走 UDP，本工具只处理 HTTP(S)/WebSocket |

---

## 第 6 步：日志上报与 Webhook

设置页还有两张卡片，用于把数据送出本机。

**日志上报**：按天 JSONL 归档上报到收集端。归档命名为 `ec-YYYY-MM-DD-<uid>-<timestamp>.jsonl`，`uid` 是设备指纹派生出的 8 位标识，`timestamp` 为创建时的 Unix 毫秒时间戳。

- 触发：距上次上报达到「每 N 分钟」**或**待上报日志达到「N MB」，任一先满足即上报一次。
- 状态展示：设置页显示当前日志总大小、下一次上报倒计时；「上报日志记录」展示每次定时/大小阈值/手动上报的过程记录（时间、触发条件、文件名与大小、结果、耗时），开始上报即写入「上报中」，完成后更新为成功或失败并记录整数 ms/s 耗时，持久化到配置目录的 `upload-history.jsonl`，最多保留最新 5000 条；列表每页 50 条，可确认后清除单条或全部记录（不会删除本地日志）。
- 请求：`POST <地址>`，`multipart/form-data`，字段 `files`；配置的认证信息写入 `Authorization: Bearer <token>`。
- 删除条件：HTTP 2xx **且**响应体返回 `success` 字符串（纯文本 `success`，或 JSON `{"success":"success"}`）。只有确认接收成功才删除本地日志；其它响应一律保留，等下一次重试，避免数据丢失。
- 「立即上报」忽略阈值，手动发一次。

**Webhook 推送**：每条记录完成后向 Hook 地址 POST：

```json
{"curl":"…","data":"…","header":{"content-type":"application/json"}}
```

`curl` 是请求参数（可直接重放），`data` 是返回数据，`header` 是返回头。推送发出即忘，不等待、不校验响应，Hook 慢或失败都不会影响抓包。

---

## 第 7 步：十万级列表与运行日志

**列表性能**：内存记录使用固定容量环形缓冲，新记录写入与淘汰最旧记录都是 O(1)，十万条时也不会整表复制；`Stats` 用增量计数，列表接口只分配当前页的摘要。界面按 200 条分页渲染，翻页会重新向后端取窗口数据，因此 DOM 节点数始终有限。设置页「调试 → 生成 10 万条测试数据」可验证最坏情况，测试后用主界面「清空」移除（容量恢复为配置值）。

**运行日志**：请求异常、代理启停、退出流程等写入 `~/Library/Application Support/httplog/logs/httplog.log`（macOS；Windows 为 `%APPDATA%\httplog\logs`）。日志只用于出错分析：文件达到 1 MB 时自动删除并重新写入，不保留历史备份，占用始终不超过约 1 MB。设置页「运行日志 → 打开日志文件夹」可直接打开目录；反馈问题时请附上该文件。

---

## 数据与隐私

- 记录只写在本机：`~/Httplog/captures/ec-YYYY-MM-DD-<uid>-<timestamp>.jsonl`。
- 默认开启脱敏，但**脱敏只处理字段名命中的值**；自定义字段请在「设置 → 敏感字段」补充。
- 导出的 HAR / JSONL 可能包含个人信息，分享前请确认。
