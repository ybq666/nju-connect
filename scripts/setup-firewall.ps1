<#
.SYNOPSIS
    为 NJU-Connect 配置最小权限的 Windows 防火墙本机回环放行规则（需管理员权限运行）。
.DESCRIPTION
    当 Windows 开启「公用网络」防火墙且系统存在回环过滤策略时，本地 127.0.0.1:1080/1081/1082
    的入站连接可能被 WFP Query User 静默丢弃（表现为连接超时 Timeout）。
    本脚本仅放行 127.0.0.1 -> 127.0.0.1 的本机回环流量，绝不对外网卡暴露任何端口。
#>
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "请以管理员身份运行 PowerShell 后再执行本脚本！"
    exit 1
}

$rootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$zjuExe = Join-Path $rootDir "zju-connect.exe"
$trayExe = Join-Path $rootDir "NjuVpnTray.exe"

Write-Host "项目目录: $rootDir"

Get-NetFirewallRule -DisplayName "NJU-Connect Local Proxy (Loopback)" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Get-NetFirewallRule -DisplayName "NJU-Connect PAC Daemon (Loopback)" -ErrorAction SilentlyContinue | Remove-NetFirewallRule

New-NetFirewallRule `
    -DisplayName "NJU-Connect Local Proxy (Loopback)" `
    -Description "Allow local loopback traffic to NJU-Connect zju-connect.exe SOCKS5/HTTP proxy ports (1080, 1081)" `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort 1080,1081 `
    -LocalAddress 127.0.0.1 `
    -RemoteAddress 127.0.0.1 `
    -Program $zjuExe `
    -Profile Any | Out-Null

New-NetFirewallRule `
    -DisplayName "NJU-Connect PAC Daemon (Loopback)" `
    -Description "Allow local loopback traffic to NJU-Connect built-in PAC server in NjuVpnTray.exe (port 1082)" `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort 1082 `
    -LocalAddress 127.0.0.1 `
    -RemoteAddress 127.0.0.1 `
    -Program $trayExe `
    -Profile Any | Out-Null

Write-Host "已成功添加两条仅限 127.0.0.1 本机回环的最小权限防火墙规则："
Get-NetFirewallRule -DisplayName "NJU-Connect*" | Select-Object DisplayName, Enabled, Direction, Action, Profile | Format-Table -AutoSize
