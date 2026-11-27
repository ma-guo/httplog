<#
  将 EC Recorder 生成的 CA 证书导入系统「受信任的根证书颁发机构」。
  需要管理员权限。Electron 侧以 Start-Process -Verb RunAs 触发 UAC 提权运行本脚本，
  结果写入 -ResultFile 供调用方读取。
#>
param(
  [Parameter(Mandatory = $true)][string]$CaPath,
  [string]$ResultFile = ''
)

$ErrorActionPreference = 'Stop'

function Write-Result([string]$Text) {
  if ($ResultFile) {
    try { Set-Content -LiteralPath $ResultFile -Value $Text -Encoding UTF8 } catch { }
  }
  Write-Output $Text
}

function Assert-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $pr = New-Object Security.Principal.WindowsPrincipal($id)
  if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw '需要管理员权限。请通过应用内的「安装 CA 证书」按钮运行（会弹出 UAC 授权）。'
  }
}

try {
  Assert-Admin

  if (-not (Test-Path -LiteralPath $CaPath)) {
    throw "找不到 CA 文件：$CaPath"
  }

  # PEM 要先转成 DER(.cer)，Windows 证书存储才认
  $cerPath = $CaPath
  if ([IO.Path]::GetExtension($CaPath).ToLower() -eq '.pem') {
    $cerPath = [IO.Path]::ChangeExtension($CaPath, '.cer')

    # 用 .NET 直接做 PEM(Base64) -> DER，比 certutil -encode 可靠
    # （certutil -encode 产出的是带 BEGIN/END 的 Base64 文本，不是二进制 DER）
    $pem = Get-Content -LiteralPath $CaPath -Raw
    $b64 = (($pem -split "`r?`n") | Where-Object { $_ -and $_ -notmatch '^-{5}' }) -join ''
    try {
      [IO.File]::WriteAllBytes($cerPath, [Convert]::FromBase64String($b64))
    }
    catch {
      # 兜底：certutil
      & certutil.exe -encode $CaPath $cerPath 2>$null | Out-Null
    }
    if (-not (Test-Path -LiteralPath $cerPath)) { throw "PEM 转 CER 失败：$CaPath" }
    if ((Get-Item -LiteralPath $cerPath).Length -eq 0) { throw "生成的 CER 为空：$cerPath" }
  }

  $cert = Import-Certificate -FilePath $cerPath -CertStoreLocation Cert:\LocalMachine\Root
  Write-Result "OK|证书「$($cert.Subject)」已导入 受信任的根证书颁发机构（指纹 $($cert.Thumbprint)）。重启目标客户端后生效。"
  exit 0
}
catch {
  Write-Result "ERROR|$($_.Exception.Message)"
  exit 1
}
