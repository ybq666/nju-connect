# 系统架构与核心机制详解

本文档详细阐述 **NJU-Connect v2.1** 的架构设计、流量路径以及解决各类疑难杂症的底层原理。

---

## 一、总体分层架构

```text
+---------------------------------------------------------------------------------------+
|                                应用消费层 (Consumers)                                 |
|  Chrome / Edge (网页)  |  VS Code Remote SSH (算力机)  |  Git / Python / curl (CLI)   |
+---------------------------------------------------------------------------------------+
          │                                  │                               │
          ▼                                  ▼                               ▼
+─────────────────────────────────+    +──────────────────────────────+    +────────────+
| 模式 A: Clash Verge (TUN/7897)  |    | ProxyCommand connect.exe     |    | HTTP 代理  |
| - 顶层: zju-connect.exe -> 直连 |    | -S 127.0.0.1:1080 %h %p      |    | :1081      |
| - 校内网段 ->「南京大学」策略组  |    +──────────────────────────────+    +────────────+
+─────────────────────────────────+                   │                              │
          │ (仅校内流量转至 1080)                      │                              │
          └─────────────────────────┬─────────────────┘                              │
                                    ▼                                                │
+────────────────────────────────────────────────────────────────────────────────────┴──+
|                    NJU-Connect 本地代理核心 (zju-connect.exe)                         |
|   - SOCKS5: 127.0.0.1:1080   |   HTTP: 127.0.0.1:1081                                 |
|   - 环境变量隔离: 剥离 HTTP_PROXY / HTTPS_PROXY，KeepAlive 与登录直走底层/隧道        |
+───────────────────────────────────────────────────────────────────────────────────────+
                                    ▲
                                    │ (全双工 Stdio 重定向 / 实时日志分析 / 短信注入)
+───────────────────────────────────────────────────────────────────────────────────────+
|                原生单文件 GUI 与守护引擎 (NjuVpnTray.exe, ~128 KB)                     |
|   - WinForms 现代卡片 GUI + 系统托盘常驻 + 跨实例唤醒 (Global EventWaitHandle)        |
|   - 僵尸假死自愈 + 阶梯退避看门狗 + 睡眠唤醒主动探活 (PowerModeChanged)               |
|   - 5 MB 持久流自动日志轮转 (vpn.log -> vpn.log.old)                                  |
|   - 模式 B: 内置 TcpListener PAC 服务 127.0.0.1:1082 (Clash 未运行时自动接管)         |
+───────────────────────────────────────────────────────────────────────────────────────+
                                    ▲
                                    │ (TLS 隧道 / KeepAlive 保活)
+───────────────────────────────────────────────────────────────────────────────────────+
|               南京大学 aTrust 安全网关 (https://vpn.nju.edu.cn:443)                   |
+───────────────────────────────────────────────────────────────────────────────────────+
```

---

## 二、五大关键技术设计

### 1. 为什么旧方案会频繁要求短信验证？自动授信如何根治？
- **根因**：深信服 aTrust 网关要求客户端在登录后调用 `/passport/v1/security/trustDevice` 登记设备指纹。如果仅在二次认证输入 `$code` 而不调用真实授信接口，或每次重连 `device_id` 漂移，会话（`sid`，通常 8~24 小时租期）过期后就会反复触发短信认证。
- **解决方案**：
  1. `NjuVpnTray.exe` 监听到 `VPN client started` 或 `Client data saved to` 后，延时 2 秒异步执行 `zju-connect.exe --config config.toml -trust-device`；
  2. 配合在 `config.toml` 中固化 `device_id` 与 `keep_alive_url = "https://authserver.nju.edu.cn/authserver/favicon.ico"`，即便关机数天 `sid` 失效，重新密码登录时网关识别出受信任的 `device_id` 也会直接免短信放行。

### 2. 代理环境变量隔离（根治 `7897` 代理回环死锁）
- **根因**：许多开发者在 Windows 用户环境变量中配置了 `HTTP_PROXY=http://127.0.0.1:7897` 与 `HTTPS_PROXY=http://127.0.0.1:7897`（指向 Clash）。Go 标准库的 `http.Transport` 默认启用 `http.ProxyFromEnvironment`，导致 `zju-connect.exe` 自身的 KeepAlive 请求被发送给 Clash `7897`，再被 Clash 的 `*.nju.edu.cn` 规则转发回 `zju-connect` 自己的 `1080` 端口！一旦 Clash 重启、退出或回环受阻，KeepAlive 立即连续 `EOF` 引发每 2 分钟死循环重启。
- **解决方案**：`VpnController.ClearProxyEnvironment()` 在拉起 `zju-connect.exe` 主进程和 `-trust-device` 子进程时，显式从 `ProcessStartInfo.EnvironmentVariables` 移除全部 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` / `FTP_PROXY` 变量，确保登录直连公网网关、心跳直穿内部 VPN 隧道（`authserver.nju.edu.cn -> 219.219.115.211:443 -> VPN`）。

### 3. Clash TUN ↔ `zju-connect` 路由死循环风暴防护
- **根因**：当 Clash 开启 TUN 模式（接管 `0.0.0.0/0` 路由）且配置了宽泛的私有网段规则（如 `IP-CIDR,10.0.0.0/8,南京大学,no-resolve`）时：
  1. 本机某应用访问了一个非南大内网的 `10.x.x.x` IP；
  2. Clash TUN 命中规则将其发往 `zju-connect.exe (127.0.0.1:1080)`；
  3. `zju-connect` 检索服务端下发的真实资源表，判定该 IP 走 `DIRECT` 直接外连；
  4. 该直连包再次落入 Clash TUN → 再次命中 `10.0.0.0/8` → 再次发回 `127.0.0.1:1080` → **1 秒内指数级递归打满 Windows 全部 16,384 个临时 TCP 端口（`WSAENOBUFS`）并狂刷数十万行日志！**
- **解决方案**：在 Clash 规则最顶部置顶 `PROCESS-NAME,zju-connect.exe,DIRECT` 与 `PROCESS-NAME,NjuVpnTray.exe,DIRECT`，确保 VPN 客户端自身发出的任何出站连接无条件直出物理网卡，从根源消灭回环可能。

### 4. 防假死自愈、阶梯退避与休眠唤醒主动探活
- **僵尸隧道终结 (`TriggerZombieRestart`)**：上游 `zju-connect` 在网关单次租期到期（约 8~10 小时）后会打印 `invalid SID` 或心跳连续 `EOF` 但进程本身不退出，导致 `1080/1081` 端口假死。`VpnController` 实时扫描输出流，命中以下任一条件即自动终结僵尸进程（15 秒防抖）：
  - 瞬时失效：`invalid SID`、`tcp tunnel authentication failed`、`ticket not found`、`session expired`；
  - 心跳连续 3 次非 OK；
  - 连续 5 次 `no available aTrust node`。
- **阶梯退避看门狗**：非用户手动断开时自动拉起重建隧道；首次掉线 `6s` 恢复，若遇断网或网关维护连续启动失败，按 `6s → 15s → 30s → 60s` 阶梯退避，收到 `KeepAlive: OK` 后立即归零。
- **睡眠唤醒主动探活**：订阅 `Microsoft.Win32.SystemEvents.PowerModeChanged`，检测到 `PowerModes.Resume` 3.5 秒后主动通过 `127.0.0.1:1080` 对 `authserver.nju.edu.cn:443` 发起一次轻量 SOCKS5 握手探活；若隧道已失效立刻自愈，无需干等 3 分钟心跳超时。

### 5. 单文件原生替代 PowerShell + Python 外壳
- 旧架构由 `start_tray.vbs` → `powershell.exe`（内存 ~178 MB，启动需冷编译 C#）+ `pythonw.exe`（每 1.5s 调用 `psutil.process_iter()` 遍历全系统数百进程，CPU 占用比 VPN 核心高 14 倍）组成。
- v2.1 将全部功能收敛进单个原生 C# WinForms 可执行文件 `NjuVpnTray.exe`（`128 KB`）：
  - 内置 `TcpListener(IPAddress.Loopback, 1082)` 实现 PAC HTTP 服务，普通用户权限即可运行，无需管理员 URLACL；
  - 每 6 秒以非阻塞 Socket 探测 `127.0.0.1:7897`（耗时 `< 1ms`，零进程遍历开销），自动在 Clash 协同模式与 PAC 独立模式间无缝切换；
  - 单实例通过 `Global\NJU_CONNECT_TRAY_MUTEX` + `Global\NJU_CONNECT_SHOW_UI_EVENT` 实现跨进程唤醒主窗口。
