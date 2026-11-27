#!/usr/bin/env bash
# 将 EC Recorder 生成的 CA 证书加入系统信任库（macOS / Linux）。
# 用法: bash scripts/install-ca.sh <ca.pem>
#
# macOS 上依次尝试：
#   1. 用户登录钥匙串（无需 root，必要时系统会弹钥匙串授权框）
#   2. 系统钥匙串（通过 osascript 弹出管理员授权框）
# 直接写 System.keychain 而不提权会报 “Write permissions error”。
set -uo pipefail

CA_PATH="${1:-}"
if [[ -z "$CA_PATH" || ! -f "$CA_PATH" ]]; then
  echo "ERROR: 找不到 CA 文件: ${CA_PATH:-<空>}" >&2
  exit 1
fi

case "$(uname -s)" in
  Darwin)
    LOGIN_ERR="$(mktemp -t ec-ca-login)"
    LOGIN_KC="$(security default-keychain -d user 2>/dev/null | tr -d '"' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [[ -z "$LOGIN_KC" ]] && LOGIN_KC="$HOME/Library/Keychains/login.keychain-db"

    if security add-trusted-cert -r trustRoot -k "$LOGIN_KC" "$CA_PATH" 2>"$LOGIN_ERR"; then
      rm -f "$LOGIN_ERR"
      echo "OK: 已加入登录钥匙串（受信任根证书）。重启目标客户端后生效。"
      exit 0
    fi

    # 回退：提权写入系统钥匙串，osascript 会弹出 macOS 管理员授权框
    AS_PATH="${CA_PATH//\\/\\\\}"
    AS_PATH="${AS_PATH//\"/\\\"}"
    ADMIN_ERR="$(/usr/bin/osascript 2>&1 <<APPLESCRIPT
set certPath to quoted form of "$AS_PATH"
do shell script "/usr/bin/security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain " & certPath with administrator privileges
APPLESCRIPT
)"
    if [[ $? -eq 0 ]]; then
      rm -f "$LOGIN_ERR"
      echo "OK: 已加入系统钥匙串（受信任根证书）。重启目标客户端后生效。"
      exit 0
    fi

    echo "ERROR: CA 安装失败。" >&2
    echo "登录钥匙串：$(cat "$LOGIN_ERR" 2>/dev/null)" >&2
    echo "系统钥匙串：$ADMIN_ERR" >&2
    echo "提示：也可在终端手动执行：" >&2
    echo "  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"$CA_PATH\"" >&2
    rm -f "$LOGIN_ERR"
    exit 1
    ;;
  Linux)
    for d in /usr/local/share/ca-certificates /etc/pki/ca-trust/source/anchors; do
      [[ -d "$d" ]] && sudo cp "$CA_PATH" "$d/ec-recorder.crt" && echo "已复制到 $d"
    done
    if command -v update-ca-certificates >/dev/null 2>&1; then
      sudo update-ca-certificates
    elif command -v update-ca-trust >/dev/null 2>&1; then
      sudo update-ca-trust extract
    fi
    echo "OK: 已加入系统信任库。重启目标客户端后生效。"
    ;;
  *)
    echo "ERROR: 不支持的平台 $(uname -s)。请手动把 $CA_PATH 导入系统信任库。" >&2
    exit 1
    ;;
esac
