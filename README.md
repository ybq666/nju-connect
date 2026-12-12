<div align="center">

<img src="nju.ico" width="84" height="84" alt="NJU-Connect Logo" />

# NJU-Connect · 南京大学校园网轻量级 VPN 客户端

**零驱动 · 纯用户态 · 原生高颜值 GUI · 免频繁短信 · 与 Clash Verge TUN 完美共生**

[![Release](https://img.shields.io/github/v/release/ybq666/nju-connect?color=7B2CBF&label=Release)](https://github.com/ybq666/nju-connect/releases)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6)](#)
[![Runtime](https://img.shields.io/badge/Dependencies-Zero%20(.NET%204.x%20Built--in)-22A06B)](#)
[![Protocol](https://img.shields.io/badge/Protocol-Sangfor%20aTrust-6A1B9A)](#)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## 为什么做 NJU-Connect？

在校外访问南京大学校内资源（统一身份认证、网上办事大厅、图书馆/知网、内网 GitLab 以及课题组 GPU 算力集群等）时，官方深信服 `aTrust` 客户端存在诸多痛点。**NJU-Connect** 基于优秀的开源协议核心 [`zju-connect`](https://github.com/Mythologyli/zju-connect)，专为南京大学新版 aTrust 网关（`vpn.nju.edu.cn`）打造了**单文件原生 Windows 桌面控制面板与全自动保活自愈引擎（`NjuVpnTray.exe`）**：

| 对比维度 | 官方深信服 aTrust 客户端 | NJU-Connect v2.4 |
| :--- | :--- | :--- |
| **开箱体验** | 需下载百兆级安装程序、强制管理员权限安装驱动并重启 | **解压即用**：Release 完整包已内置官方核心；缺失核心时 GUI 自动拉取校验 |
| **环境自愈** | 端口冲突/防火墙拦截黑盒报错，排查困难 | **内置环境体检与一键修复 (`EnvDoctor`)**：自动检测目录、端口、防火墙、Clash TUN 回环并支持一键 UAC 放行 |
| **系统侵入** | 强制安装虚拟网卡、WFP 过滤驱动（`aTrustNetflt_1`）及 7+ 常驻守护进程 | **零驱动、纯用户态、仅监听本地环回端口 (`127.0.0.1:1080/1081/1082`)** |
| **与 Clash 共存** | 强占 `0.0.0.0/0` 全局路由，与 Clash TUN 严重冲突死锁 | **完美共生**：作为 Clash 专属内网 SOCKS5 上游节点，置顶进程防回环规则并自动预警 |
| **无 Clash 兜底** | 不支持局部代理分流 | **内置轻量 PAC 服务器 (`1082`)**：Clash 运行时自动退让，关闭时自动接管 |
| **频繁短信认证** | 后台常驻保活但高占用 | **自动 `trust-device` 设备授信 + 指纹固化 + HTTP 心跳**，实现跨周免短信 |
| **长时间挂机假死** | — | **多维僵尸隧道自愈 + 认证熔断防锁号 + 阶梯退避看门狗 + 睡眠唤醒主动探活** |
| **开发者友好度** | 黑盒不可集成 | 原生暴露标准 `SOCKS5 (1080)` / `HTTP (1081)`，直连 VS Code Remote SSH / CLI / Git |
| **运行依赖与体积** | 200 MB+ 内存多进程 | 单文件原生 GUI 仅 **~173 KB**，零 Python/Node/PowerShell 依赖，内置 `.NET 4.x` 秒开 |

---

## 界面预览

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/gui-launch.png" alt="启动与账号认证界面" width="360" /><br />
      <sub><b>启动与账号配置</b>（记住凭据、密码显隐、快捷环境体检入口）</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/gui-connected.png" alt="已连接运行态" width="360" /><br />
      <sub><b>已连接运行态</b>（实时内网 IP、分流模式与心跳保活）</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/gui-sms.png" alt="短信二次验证高亮态" width="360" /><br />
      <sub><b>短信二次验证</b>（自动唤醒高亮、默认附带 <code>$</code> 授信）</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/gui-env-doctor.png" alt="运行环境体检与一键修复" width="420" /><br />
      <sub><b>内置环境体检与一键修复</b>（防火墙放行、Clash TUN 防回环、端口检测与隧道实测）</sub>
    </td>
  </tr>
</table>

---

## 核心特性

- **智能 L3 双通道 + 学术库全自动分流 + Clash 双向联动 + 免踢 WebVPN (`v2.4.1`)**：
  - 自动将服务端 `clientResource` 清洗为「**校内全量 L3 + 校外学术库 TCP**」双通道策略，解决 `selearning.nju.edu.cn` / `www.nju.edu.cn` / `jw.nju.edu.cn` 等校内网站走 TCP Tunnel 报 `tcp tunnel connection not allowed` 的顽疾，校内网站无论平时还是维护期均可原域名无感直达；
  - 自动从服务端 250+ 学术资源清洗导出纯净学术数据库规则集（知网、万方、IEEE、ScienceDirect、Springer 等），经 `127.0.0.1:1082/academic-rules.yaml` 与动态 `/proxy.pac` 自动同步至 Clash（支持命名管道零重载热刷新）与纯 PAC 模式，查文献下论文全自动直享校内机构权限；
  - 托盘通过 Clash Verge 命名管道在连接时自动将「南京大学」策略组切换为 `南京大学VPN`，并在手动断开、异常熔断或退出时自动切回 `DIRECT`；主界面与托盘同步提供一键 **「WebVPN 免踢入口」**（复用当前 `client_data.json` 会话注入隔离 Edge 窗口），彻底告别网页登录互踢。
- **内置「环境体检与一键修复」引擎 (`EnvDoctor`)**：
  - 平时**零管理员权限、零打扰**，后台静默哨兵自动护航；点击主界面右上角「环境体检」随时执行 6 项全自动检查：运行目录与写权限（拦截压缩包未解压在 `%TEMP%` 直接运行）、核心引擎完整性、本地 `1080/1081/1082` 端口占用进程与 Windows Hyper-V/WSL 动态保留端口段冲突、Windows 防火墙回环放行状态、官方深信服 aTrust 冲突进程、Clash TUN 防回环规则检测；
  - **免外部脚本一键自愈**：检测到防火墙回环拦截、系统保留端口封死或 Clash 缺失防回环脚本时，直接内置 `--fix-firewall` / `--fix-dynamicport` 按需触发瞬态 UAC 一键修复，或安全注入/复制 Clash 脚本，并支持一键实测经由 `127.0.0.1:1080` 穿透至校内网关的端到端延迟。
- **开箱即用 + 核心自动引导（零手动下载）**：Release 完整压缩包已直接集成官方原版 `zju-connect.exe (v1.3.1)`；即便只下载单文件 `NjuVpnTray.exe` 或源码自行编译，首次连接时程序也会自动从官方源/多镜像容灾拉取核心引擎，并经 **SHA-256 强校验** 与原生内存解压后无缝连接。
- **原生高颜值南大紫 GUI + 系统托盘常驻**：单文件 `NjuVpnTray.exe` 零外部依赖；支持高 DPI 锐利渲染、Windows 11 圆角阴影、单实例跨进程唤醒（已在后台运行时再次双击直接呼出主窗口）、以及开机 `--silent` 静默自启。
- **内置短信验证与自动设备授信**：自动抓取手机号并高亮置顶验证码输入框；默认勾选自动附加 `$` 前缀，并在登录成功后异步调用 `zju-connect -trust-device` 登记服务端受信任终端。
- **彻底隔离代理环境变量**：启动核心子进程与授信子进程前自动剥离 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`，杜绝 KeepAlive 心跳误绕本地 Clash (`7897`) 导致的死循环。
- **防假死自愈 + 防锁号认证熔断 (`AuthGuard`) + 阶梯退避 + 睡眠唤醒探活**：
  - **认证与多端互踢保护 (`AuthGuard` & `KickGuard`)**：监测到学工号/密码错误、账号锁定或本地端口绑定冲突时秒级熔断并弹窗聚焦修正；检测到同账号在多台设备同时挂机引发短时间频繁互踢（`invalid SID`）时自动避让暂停，杜绝双机乒乓掉线；
  - 实时嗅探 `invalid SID` / `session expired` / 连续 3 次 KeepAlive 失败 / 连续 5 次无可用节点，毫秒级终结僵尸进程并无感重建；
  - 断网/维护场景下看门狗按 `6s → 15s → 30s → 60s` 自动阶梯退避；
  - 监听 `SystemEvents.PowerModeChanged`，电脑从休眠唤醒后主动经由 SOCKS5 探活，失效即刻自愈。
- **内置零权限 PAC 服务器 (`127.0.0.1:1082`)**：基于纯用户态 `TcpListener` 实现（无需管理员 URLACL，支持 `GET`/`HEAD`），每 6 秒以 `< 1ms` 非阻塞 TCP 探测自动感知 Clash 状态并动态接管或退让。
- **5 MB 自动日志轮转**：持久流写入 `vpn.log`（支持记事本实时打开查看），达 5 MB 自动归档至 `vpn.log.old`。

---

## 快速开始（真正开箱即用）

### 第 1 步：下载解压，直接双击启动

1. 前往本仓库 [Releases](https://github.com/ybq666/nju-connect/releases/latest) 下载 **开箱即用完整包** `nju-connect-v2.4.1-win-x64.zip`（**已内置官方原版 `zju-connect.exe v1.3.1` 核心**、配置模板、分流规则、Clash 脚本与一键工具，**无需再去上游下载任何文件**）；
2. 解压至任意不含中文空格的目录（如 `D:\nju-connect\`），直接双击运行 **`NjuVpnTray.exe`**；
   > 💡 如果你是通过 `git clone` 自行编译，或只下载了单个 `NjuVpnTray.exe`，同样无需手动下载——首次点击「立即连接 VPN」时，程序会自动从上游拉取核心并通过 SHA-256 校验后自动连接！

### 第 2 步：输入账号登录（首次短信一次，后续免短信）

1. 在图形界面中输入你的**南大学工号**与**统一身份认证密码**，勾选「记住账号密码」，点击 **「立即连接 VPN」**；
2. 首次在新设备登录时，界面会自动高亮「短信二次认证」卡片，输入手机收到的 6 位验证码并按 `Enter` 即可（默认自动登记为受信任设备，后续长期免短信）；
3. 建议首次连接成功后，打开自动生成的 `client_data.json`，将其中的 `device_id` 复制写入 `config.toml` 的 `device_id = "..."` 以永久固化设备指纹。

### 第 3 步：按需选择分流方式（默认开箱自动生效）

- **方式 A：配合 Clash Verge Rev / Mihomo（推荐）**
  - 按 [Clash 深度联动指南](docs/CLASH_GUIDE.md) 导入 [`clash/nju-vpn-script.js`](clash/nju-vpn-script.js)；
  - **关键**：必须保留规则最顶部的 `PROCESS-NAME,zju-connect.exe,DIRECT`，避免开启 TUN 模式时产生回环死循环。
- **方式 B：不使用 Clash（开箱即用 PAC 自动分流）**
  - 无需任何操作！`NjuVpnTray.exe` 检测到本机未运行 Clash (`7897`) 时，会自动通过内置 `127.0.0.1:1082/proxy.pac` 挂载系统 PAC 规则，实现校内走代理、公网直连。
- **方式 C：VS Code Remote SSH / 终端直连**
  - **SSH 穿透**：在 `~/.ssh/config` 中配置 `ProxyCommand connect.exe -S 127.0.0.1:1080 %h %p`（`connect.exe` 可用 Git Bash 自带的 `connect.exe` 或开源 `gotoh/ssh-connect`）；
  - **终端 CLI**：临时设置 `$env:http_proxy="http://127.0.0.1:1081"; $env:https_proxy="http://127.0.0.1:1081"`。

> **新机防踩坑提示**：若连接公共 Wi-Fi 遇到防火墙拦截本地 `127.0.0.1:1080/1081/1082` 超时，程序会在建连后自动探活并弹出 **一键放行（UAC）** 提示；你也可以随时点击主界面右上角 **「环境体检」** 一键完成防火墙放行、Clash TUN 防回环配置与校内端到端连通实测（无需手动运行 PowerShell 脚本）。

---

## 从源码编译

无需安装 Visual Studio 或 .NET SDK，Windows 10/11 均自带 `.NET Framework 4.x csc.exe`：

```powershell
git clone https://github.com/ybq666/nju-connect.git
cd nju-connect
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
# 可选：附加 -FetchCore 参数可在编译时同步拉取并校验 zju-connect.exe
# powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -FetchCore
```

编译完成后会在根目录生成单文件 `NjuVpnTray.exe`（自动嵌入 `nju.ico` 图标）；即使未附加 `-FetchCore`，首次运行 `NjuVpnTray.exe` 点击连接时也会自动拉取核心引擎。

---

## 项目结构

```text
nju-connect/
├── NjuVpnTray.cs                 # 原生 C# WinForms GUI、托盘引擎、自动核心引导器与内置 PAC 服务源码
├── build.ps1                     # 一键零依赖编译脚本（调用系统 csc.exe，支持 -FetchCore）
├── config.example.toml           # 南京大学 vpn.nju.edu.cn 配置文件示例模板
├── nju.pac                       # 独立 PAC 自动分流规则库
├── clash/
│   └── nju-vpn-script.js         # Clash Verge Rev / Mihomo 纯净版防回环预处理脚本
├── scripts/
│   └── setup-firewall.ps1        # 一键配置 127.0.0.1 最小权限防火墙回环放行脚本
├── licenses/
│   └── zju-connect-AGPL-3.0.txt  # 上游核心 zju-connect 完整开源许可证副本
├── .github/workflows/
│   └── release.yml               # GitHub Actions 自动编译与开箱包构建发布流水线
├── docs/
│   ├── ARCHITECTURE.md           # 深度架构、防回环与自愈原理解析
│   ├── CLASH_GUIDE.md            # Clash Verge Rev / Mihomo 联动配置完整手册
│   ├── TROUBLESHOOTING.md        # 常见问题与真实踩坑排查大全
│   ├── CHANGELOG.md              # 版本更新日志
│   └── assets/                   # GUI 三态预览截图
├── 一键连接南京大学VPN.bat        # 命令行调试直连入口（自动剥离代理环境变量）
├── 停止VPN.bat                   # 一键彻底停止所有进程并还原 1082 PAC 注册表
├── start_tray.vbs                # 兼容启动引导脚本
├── 启动南大VPN托盘助手.vbs        # 双击快速启动入口
├── nju.ico / tray_*.ico          # 应用与托盘状态图标
├── THIRD_PARTY_NOTICES.md        # 第三方开源组件与聚合合规声明
└── LICENSE                       # MIT 开源许可证
```

---

## 详细文档导航

- [系统架构与核心机制详解](docs/ARCHITECTURE.md) — 深入解析设备授信、环境变量隔离、TUN 防回环、睡眠唤醒探活与内置 PAC 架构
- [Clash Verge Rev / Mihomo 联动指南](docs/CLASH_GUIDE.md) — 预处理 JS 脚本与 UI YAML 模板配置详解
- [故障排查与排坑手册](docs/TROUBLESHOOTING.md) — 公用防火墙回环拦截、TUN 路由风暴、1081 端口冲突、禁用官方 aTrust 驱动等完整排查方案
- [更新日志 (CHANGELOG)](docs/CHANGELOG.md) — v1.0 至 v2.3 演进记录

---

## 开源许可与致谢

- 本项目原创代码（`NjuVpnTray.cs`、脚本与文档）采用 [MIT License](LICENSE) 开源；
- 底层 aTrust/EasyConnect 用户态隧道核心基于开源项目 [Mythologyli/zju-connect](https://github.com/Mythologyli/zju-connect)（采用 [AGPL-3.0](licenses/zju-connect-AGPL-3.0.txt) 开源），Release 完整包以独立可执行文件聚合形式随附原版 `zju-connect.exe`，详见 [第三方组件声明](THIRD_PARTY_NOTICES.md)；
- 本项目仅作为南京大学师生合法访问校内教学与科研资源的轻量级客户端工具；请妥善保管本地 `config.toml` 与 `client_data.json`，切勿将其提交至任何公共代码仓库。
