@echo off
chcp 65001 >nul
cd /d "%~dp0"
title 停止南大 VPN
echo 正在彻底停止南京大学 VPN 托盘助手与核心隧道进程...

REM 1. 停止原生托盘程序与 VPN 核心
taskkill /F /IM NjuVpnTray.exe >nul 2>&1
taskkill /F /IM zju-connect.exe >nul 2>&1

REM 2. 兜底清理可能残留的旧版 PowerShell 托盘与 Python PAC 守护，并还原 1082 PAC 注册表
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ^
  "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*tray_app.ps1*' -or $_.CommandLine -like '*pac_daemon.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }; " ^
  "$reg='HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; " ^
  "$u=(Get-ItemProperty -Path $reg -Name AutoConfigURL -ErrorAction SilentlyContinue).AutoConfigURL; " ^
  "if ($u -like '*1082*') { Remove-ItemProperty -Path $reg -Name AutoConfigURL -ErrorAction SilentlyContinue }" >nul 2>&1

echo 已成功彻底停止所有 NJU-Connect 进程！
timeout /t 2 >nul
