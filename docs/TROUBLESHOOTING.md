# 故障排查与实战排坑手册

本文汇总了 NJU-Connect 在 Windows 10/11 + Clash TUN 环境下实际遇到并彻底根治的典型问题与排查方法。

---

## 1. 连接 `127.0.0.1:1080 / 1081 / 1082` 全部超时（Timeout）

### 症状
- `vpn.log` 显示 `SOCKS5 server listening on 127.0.0.1:1080`，端口确实在 `LISTENING`；
- 但 Clash、SSH、curl 访问 `127.0.0.1:1080/1081/1082` 均不是 `Connection Refused`，而是静默超时（`SYN_SENT` 丢包）。

### 根因
当 Windows **公用网络（Public）防火墙**开启，且系统中存在指向 `127.0.0.0/8` 的规则（例如某些本地沙箱工具创建的回环规则）时，Windows Defender Firewall 会启用回环过滤，导致 WFP `Query User`（`FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4`）静默拦截没有显式入站放行规则的本地监听服务。

### 解决方法
以**管理员身份**运行仓库自带的一键脚本：
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup-firewall.ps1
```
该脚本仅添加两条最小权限规则（`LocalAddress=127.0.0.1`、`RemoteAddress=127.0.0.1`），只放行本机回环访问 `zju-connect.exe (1080, 1081)` 与 `NjuVpnTray.exe (1082)`，不会对外网网卡开放任何端口。

---

## 2. 日志出现大量 `10.x.x.x:<port> -> DIRECT` 刷屏并报 `WSAENOBUFS`

### 症状
- 短短几秒钟内 `vpn.log` 暴涨数 MB，满屏同一个 `10.x.x.x` IP 和端口重复打印 `-> DIRECT`；
- 紧接着出现 `bind: An operation on a socket could not be performed because the system lacked sufficient buffer space or because a queue was full`。

### 根因
Clash 开启了 TUN 模式，但规则顶部**缺少 `PROCESS-NAME,zju-connect.exe,DIRECT`**，导致非南大内网 `10.x` 流量在 `Clash TUN ↔ zju-connect DIRECT` 之间发生无限递归打爆系统临时端口池。

### 解决方法
检查 Clash 规则最顶部是否已置顶以下两条规则（详见 [Clash 联动指南](CLASH_GUIDE.md)）：
```yaml
- PROCESS-NAME,zju-connect.exe,DIRECT
- PROCESS-NAME,NjuVpnTray.exe,DIRECT
```

---

## 3. 日志反复出现 `127.0.0.1:7897 -> DIRECT` 与 `KeepAlive: EOF`

### 症状
- `vpn.log` 中每次启动或心跳前出现 `127.0.0.1:7897 -> DIRECT`，随后 KeepAlive 报 `EOF` 或 `proxyconnect tcp: dial tcp 127.0.0.1:7897`；
- 客户端陷入每 2 分钟触发 `[AutoHeal]` 自动重启的死循环。

### 根因
系统/用户环境变量设置了 `HTTP_PROXY` / `HTTPS_PROXY=http://127.0.0.1:7897`，被 `zju-connect.exe` 继承。

### 解决方法
使用本项目的 `NjuVpnTray.exe`（v2.0+）或 [`一键连接南京大学VPN.bat`](../一键连接南京大学VPN.bat) 启动，它们已内置代理环境变量自动剥离，确保 KeepAlive 直穿内部隧道。

---

## 4. 启动报错 `HTTP listen failed: bind: forbidden permissions`（1081 端口冲突）

### 症状
`vpn.log` 报错：`HTTP listen failed: listen tcp 127.0.0.1:1081: bind: An attempt was made to access a socket in a way forbidden by its access permissions.`

### 根因
部分第三方网络软件或 Hyper-V/WSL 会修改 Windows TCP 动态临时端口起始值（从 1024 开始），导致系统服务（如 `PolicyAgent`）开机抢占了 `1081` 端口。

### 解决方法
以**管理员身份**打开 PowerShell，将动态端口范围永久恢复为 IANA 标准范围并重启 `PolicyAgent`：
```powershell
netsh int ipv4 set dynamicport tcp start=49152 num=16384
netsh int ipv6 set dynamicport tcp start=49152 num=16384
netsh int ipv4 set dynamicport udp start=49152 num=16384
netsh int ipv6 set dynamicport udp start=49152 num=16384
Restart-Service PolicyAgent -Force
```

---

## 5. 如何禁用已安装的官方深信服 `aTrust` / `EAIO` 后台服务与驱动（不卸载、可随时恢复）

如果本机之前装过官方深信服 `aTrust` 客户端，即便没打开它的托盘，其后台 `eaio_service`、`aTrustService`、WFP 内核驱动 `aTrustNetflt_1` 与两个守护计划任务仍会开机自启占内存。可以管理员身份运行以下命令彻底停用：

```powershell
# 1. 禁用守护计划任务（防止自动复活）
Disable-ScheduledTask -TaskName "aTrustDaemonGuarder", "eaio_watchdog_daily" -ErrorAction SilentlyContinue

# 2. 禁用并停止相关服务与内核驱动
foreach ($s in @("eaio_service", "aTrustService", "SangforPWEx")) {
    sc.exe config $s start= disabled
    Stop-Service -Name $s -Force -ErrorAction SilentlyContinue
}
sc.exe config aTrustNetflt_1 start= disabled
sc.exe stop aTrustNetflt_1
```

将来如需恢复官方客户端，将上述 `disabled` 改回 `auto`/`demand` 并重新 `Enable-ScheduledTask` 即可。

---

## 6. VS Code Remote SSH 连接校内算力机配置示例

在 `C:\Users\<你的用户名>\.ssh\config` 中添加：

```ssh
Host nju-gpu
    HostName 172.19.x.x
    User your_username
    Port 22
    ServerAliveInterval 30
    ServerAliveCountMax 3
    # 通过 NJU-Connect 的本地 SOCKS5 (1080) 端口直接穿透，无需系统全局代理
    ProxyCommand "C:/path/to/connect.exe" -S 127.0.0.1:1080 %h %p
```

> 提示：Windows 版 Git 自带 `connect.exe`（位于 `C:\Program Files\Git\mingw64\bin\connect.exe`），可直接填该路径，无需额外下载。
