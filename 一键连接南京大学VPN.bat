@echo off
chcp 65001 >nul
cd /d "%~dp0"
title 南京大学校园网 VPN (aTrust 命令行直连)

REM 清除可能继承的本地代理环境变量，防止回环依赖 Clash(7897)
set HTTP_PROXY=
set HTTPS_PROXY=
set ALL_PROXY=
set NO_PROXY=
set http_proxy=
set https_proxy=
set all_proxy=
set no_proxy=

cls
echo ========================================================
echo   南京大学 aTrust 校园网 VPN 命令行直连工具
echo ========================================================
echo [提示] 推荐使用托盘版 NjuVpnTray.exe 获得全自动保活与自愈。
echo [技巧] 如遇短信认证，在验证码前加 $（如 $123456）可跳过二次认证。
echo ========================================================
echo 连接成功后，本机将开启以下代理：
echo   - SOCKS5 代理: 127.0.0.1:1080
echo   - HTTP   代理: 127.0.0.1:1081
echo ========================================================
echo 如需断开连接，直接关闭本窗口即可。
echo.
zju-connect.exe --config "%~dp0config.toml"
echo.
pause
