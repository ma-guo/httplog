# Httplog 上报服务

接收 Httplog「设置 → 日志上报」发出的归档文件。客户端把待上报的
`ec-YYYY-MM-DD-<uid>-<timestamp>.jsonl` 放在一个 `multipart/form-data` 请求里，本服务校验
Bearer token 后逐个落盘，返回 `success`，客户端才会删除本地日志。

- 单文件程序，只依赖 `gopkg.in/yaml.v3`
- 配置文件为 YAML，端口、token、保存目录都可改
- 重名文件自动加序号，绝不覆盖已有文件，并发安全
- 请求体上限 1 GiB；保存目录不存在会自动创建

## 快速开始

```bash
cd server
cp config.example.yaml config.yaml
# 编辑 config.yaml：至少把 bearerToken 换成随机串
go run . -config config.yaml
```

生成一个随机 token：

```bash
openssl rand -hex 24
```

## 构建与运行

```bash
make build       # 编译到 bin/httplog-server（当前平台）
make run         # go run . -config config.yaml
make test        # 单元测试
make check       # go vet + go test
```

交叉编译 Linux（纯静态二进制，目标机不需要安装 Go、也不依赖 libc）：

```bash
make build-linux
# dist/httplog-server-linux-amd64
# dist/httplog-server-linux-arm64
```

版本号默认取 `git describe --tags --always --dirty`，也可以在命令行覆盖：

```bash
make build-linux VERSION=v0.1.0
```

把对应架构的二进制传到 Linux 服务器后直接运行：

```bash
chmod +x httplog-server-linux-amd64
./httplog-server-linux-amd64 -config /etc/httplog/server.yaml
```

其他命令：`make test-race`、`make fmt`、`make tidy`、`make clean`。

启动后把 Httplog 的「上报地址」填成 `http://<服务器>:9000/record/upload`，
「认证信息」只填 token 本身（客户端会加 `Authorization: Bearer `）。

## 配置

```yaml
port: 9000
bearerToken: "change-me-to-a-long-random-token"
saveDir: "./uploads"
trustedProxies:
  - 127.0.0.1/32
  - ::1/128
```

| 字段 | 必填 | 默认 | 说明 |
|---|---|---|---|
| `port` | 否 | `9000` | 监听端口，监听所有网卡 |
| `bearerToken` | 是 | — | 上报认证 token，不能包含空白字符；留空会拒绝启动 |
| `saveDir` | 否 | `uploads` | 保存目录；相对路径按**配置文件所在目录**解析，支持 `~` 与 `~/xxx` |
| `trustedProxies` | 否 | `127.0.0.1/32`、`::1/128` | 信任的反向代理地址，支持 CIDR 与单个 IP |

未知配置项会直接报错，避免拼写错误被静默忽略。

## 接口

```
POST /record/upload
Authorization: Bearer <token>
Content-Type: multipart/form-data

files=@ec-2026-11-28-a1b2c3d4-1764298707000.jsonl
```

字段名建议用 `files`，但服务会接收所有带文件名的 part；不带文件名的普通
表单字段会被忽略。所有接口都固定在 `/record` 前缀下，其他路径返回 404。

| 响应 | 含义 |
|---|---|
| `200` + 纯文本 `success` | 全部文件已落盘，客户端会删除本地日志 |
| `400` | 没有文件 part，或请求体读取失败 |
| `401` | 缺少 / 错误的 Bearer token，需检查客户端「认证信息」 |
| `413` | 单次请求超过 1 GiB |
| `415` | Content-Type 不是 `multipart/form-data` |
| `404` | 路径不在 `/record` 下 |
| `500` | 磁盘写入失败（本次请求已写入的文件会回滚删除） |

`GET /record/healthz` 返回 `ok`，不需要认证，可用于探活。

认证失败会记一行日志，包含来源 IP、请求方法与路径、失败原因（缺少头 / 非
Bearer 格式 / token 不匹配），但**不会记录 token 本身**：

```
2026/11/28 11:56:22 认证失败：Bearer token 不匹配 from 203.0.113.7:49443（POST /record/upload）
```

## 重名处理

保存时用 `O_CREATE|O_EXCL` 打开文件，同名则依次尝试数字后缀：

```
ec-2026-11-28.jsonl
ec-2026-11-28-1.jsonl
ec-2026-11-28-2.jsonl
```

同一请求里的多个同名 part、以及重试请求里的同名文件，都按这个规则处理。
文件名中的目录部分（`../`、`..\`）会被丢弃，只保留 basename，避免写到保存
目录之外。

## 部署提示

- 服务本身不提供 TLS。放到公网时建议用 Nginx / Caddy 反向代理并启用 HTTPS。
- **Nginx 默认 `client_max_body_size 1m`**，而客户端一次可能上报十几 MB，超限时
  Nginx 会在请求到达本服务前直接返回 413（响应头里 `Server: nginx`）。至少调到
  大于客户端「日志达到 N MB 上报」的值：

```nginx
server {
    listen 443 ssl;
    server_name collector.example.com;
    client_max_body_size 64m;   # 建议 64m~1g

    location /record/ {
        proxy_pass http://127.0.0.1:9000;
        proxy_read_timeout 300s;
        proxy_request_buffering off;   # 可选：大文件直接透传

        # 让服务日志记录真实客户端 IP
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

- 本服务自身的请求体上限是 1 GiB；超过这个值才会由服务返回 413。
- **真实 IP**：服务默认信任本机回环代理，所以 nginx 与上报服务在同一台机器时，
  上面的 `X-Real-IP` / `X-Forwarded-For` 配置后日志会显示客户端公网 IP，而不是
  `127.0.0.1`。如果 nginx 在 Docker 或其他机器，把它的地址或网段加入
  `trustedProxies`，例如 `172.18.0.0/16`。
- 只有来自 `trustedProxies` 的请求才会读取转发头；其他来源直接使用 TCP 对端地址，
  防止客户端伪造 `X-Forwarded-For`。
- 保存目录建议单独挂盘，并限制系统用户权限；日志里可能包含 Cookie、Token
  （取决于 Httplog 的脱敏设置），注意访问控制。
- systemd 示例：

```ini
[Unit]
Description=Httplog upload receiver
After=network.target

[Service]
WorkingDirectory=/opt/httplog-server
ExecStart=/opt/httplog-server/server -config /etc/httplog/server.yaml
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

## 开发

```bash
cd server
go test ./... -race
go vet ./...
```
