# 更新日志 (Changelog)

## v2.4.1 (2026-12-12)

### 新增与全面稳定性加固（学术数据库全自动分流 + 休眠/关机/熔断边界修复）
- **南大图书馆校外学术数据库全自动分流联动 (`AcademicRuleExporter`)**：
  - `SmartL3ResourceManager` 在生成 `resource_l3.json` 的同时，自动从服务端 250+ 校外学术资源中提取纯净学术域名（知网、万方、维普、读秀、IEEE、ACM、ScienceDirect/Elsevier、Springer、Nature、Wiley、Web of Science 等），内置严格黑名单自动剔除 Google/Cloudflare/通用开源 CDN/广告埋点/百度网盘/`arxiv.org` 等非授权基础设施并做后缀去重，导出为 `nju-academic-rules.yaml`；
  - 内置 `127.0.0.1:1082` HTTP 服务新增 `/academic-rules.yaml` 端点（含内置精选规则兜底，永不 404），并同步在 `/proxy.pac` 动态合并学术库匹配逻辑，让 Clash 与纯 PAC 用户均可无感直享南大校内机构论文下载权限；
  - `ClashAutoSync` 新增 `TryRefreshRuleProvider` 命名管道热刷新能力，资源表更新后自动调用 `PUT /providers/rules/nju-academic` 零重载生效；`EnvDoctor` 一键注入 Clash 脚本时同步预置初始 `ruleset/nju-academic-rules.yaml` 缓存防止首次冷启动报错。
- **全量官方校内 IP 段对齐与邮箱去绕路**：
  - 对照南大官方「校内全量地址」，在 `clash/nju-vpn-script.js`、`nju.pac` 与内置兜底模板中补齐 `58.192.32.0/20`、`58.192.48.0/21`、`58.193.224.0/19`、`180.209.0.0/20`、`210.29.240.0/20`、`202.38.2.0/23` 等 6 个官方校内网段；
  - 将托管于腾讯企业邮的 `mail.nju.edu.cn` 置顶直连，彻底消除先走 `1080` 再绕回公网 TUN 的双重绕路延迟。
- **彻底修复休眠唤醒心跳静默抢跑误杀**：
  - 新增 `PowerModes.Suspend` 挂起状态暂停检测，并在 `CheckKeepAliveSilence` 中引入定时器时钟跳跃检测（`>= 15s` 或时钟回拨），根治系统休眠唤醒瞬间 WinForms 定时器比 `PowerModes.Resume` 早 1–2 秒触发导致强杀活隧道（`ExitCode=-1`）的问题；`ProbeAfterResumeAsync` 同步增加原子防重入锁与动态配置端口支持。
- **修复关机/Clash 重载时的 PAC 闪烁接管竞态与 Clash 联动盲区**：
  - `TrayAppContext` 对 Clash 离线接管 PAC 新增连续 3 次（18 秒）去抖，并在 `Environment.HasShutdownStarted` / `SessionEnding` 关机窗口严禁写入系统代理注册表；
  - `AuthGuard` / `KickGuard` 触发熔断离线时自动调用 `ClashAutoSync` 将「南京大学」策略组切回 `DIRECT`，杜绝可直连校内网站报 502；监测到 Clash 晚于托盘启动或中途重启恢复在线时自动补发策略组与规则集同步；
  - `Win32Native.SendNamedPipeHttp` 引入 `CancelIoEx` 硬超时保护，杜绝命名管道挂起阻塞关机。
- **重连性能与工程安全优化**：
  - `SmartL3ResourceManager` 精准区分「网关网络不可达/超时」与「会话过期」，公网断网期间跳过无效核心重登直接进入阶梯退避；
  - 同 `device_id` 确认授信后 12 小时内自动重连不再重复拉起外部 `-trust-device` 子进程（托盘手动校验仍实时执行）；
  - `.gitignore` 补全忽略 `.webvpn_profile/`、`resource_l3.json*` 与 `nju-academic-rules.yaml*`，严防浏览器隔离会话凭证误提交。

---

## v2.4.0 (2026-12-07)

### 重大架构升级（智能 L3 双通道 + Clash 策略自动联动 + WebVPN 免踢直达）
- **智能「校内全量 L3 + 学术数据库 TCP」双通道 (`SmartL3ResourceManager`)**：
  - 彻底解决南大 aTrust 网关在 TCP Tunnel 模式下拒绝部分校内服务器（如 `selearning.nju.edu.cn`、`www.nju.edu.cn`、`jw.nju.edu.cn` 等 `202.119.32.x` 报错 `tcp tunnel connection not allowed`），导致网站维护期间既无法公网直连（483 拦截）也无法走 VPN 代理的问题；
  - 保留原版上游 `zju-connect.exe v1.3.1` 零改动，由托盘在连接阶段自动拉取服务端 `clientResource` 并做智能分治清洗：为「校内全量地址」与内网 DNS 启用 L3 通道 (`enableTCPPrefL3: true`)，同时剔除外部数据库条目中与之重叠的校内静态 IP 项，保留知网等纯域名校外学术数据库继续走 TCP Tunnel；
  - 已登录会话可直接以 `--sid` + `--resource-file` 一步秒开双通道；首次登录或租期过期重登完成 `Client data saved` 后自动在 1 秒内以同一 `sid` 无感热升级，不触发二次短信、不自踢、零切换冲突。
- **Clash 策略组自动双向联动 (`ClashAutoSync`)**：
  - `clash/nju-vpn-script.js` 与 `nju.pac` 统一将全部 `*.nju.edu.cn` 与 `202.119.32.0/19` 路由至 L3 通道（仅留网关与 `*.atrust.nju.edu.cn` 直连防回环），校内任意站点无论正常或维护期均可原域名无感直达；
  - 托盘通过 Clash Verge / Mihomo 命名管道或本地控制器，在 VPN 连上时自动将「南京大学」策略组切为 `南京大学VPN`，并在手动断开 VPN 或退出托盘时自动切回 `DIRECT`。
- **内置「WebVPN 免踢入口」(`WebVpnLauncher`)**：
  - 主界面顶部与托盘右键菜单新增 `WebVPN` 免踢入口；点击即可将 `client_data.json` 中活跃的 `sid` 会话注入隔离 Edge 窗口直达 `https://vpn.nju.edu.cn/portal/`，与桌面 `zju-connect` 隧道完美共存、彻底告别网页登录互踢。

---

## v2.3.2 (2026-12-02)

### 新增与重要优化（跨设备互踢防护 + 体检日志去噪）
- **新增多端并发互踢避让熔断 (`KickGuard`)**：
  - 针对同一学号同时在多台电脑（如宿舍台式机 + 随身笔记本）运行导致 aTrust 网关单并发互斥、双方看门狗每隔 ~60 秒互相顶号下线（`invalid SID` 乒乓死循环）的真实痛点；
  - 当检测到 6 分钟内连续出现 3 次存活不足 150 秒即被踢的短命会话时，自动判定为「多端并发互踢」并熔断自动重连、弹窗引导让出连接权（需在本机恢复时点击「立即连接 VPN」或「重连」即可重新接管）。
- **彻底消除自检引起的 `SOCKS5 EOF` 报错噪音**：
  - 将建连后防火墙放行探活与 `EnvDoctor` 运行态检测统一升级为完整端到端 `SOCKS5 CONNECT` 握手验证（正常穿透 `authserver.nju.edu.cn:443` 后四次挥手关闭），不再因半途断开产生无意义的 `[SOCKS5] ... EOF` 错误日志。
- **动态端口感知与官方冲突检测增强**：
  - `EnvDoctor` 现在会动态读取 `config.toml` 中用户实际配置的 `socks_bind` / `http_bind` 端口并兼容识别已在运行的服务实例（不再误报 `NjuVpnTray:1082` 占用）；
  - 官方客户端冲突扫描同步补充识别 `aTrustXtunnel`。

---

## v2.3.1 (2026-12-01)

### 稳定性加固
- **新增「心跳静默超时自愈」(`CheckKeepAliveSilence`)**：
  - 修复了当 `zju-connect` 底层长连接因出口网络闪断或 NAT 会话超时陷入 TCP 半开/协程静默僵死（既无 `KeepAlive: OK` 也不输出显式报错，`1080` 堆积 `CloseWait`）时看门狗无法感知的问题；
  - 已连接状态下若超过 **240 秒（4 分钟）** 未收到新的 `KeepAlive: OK`，立即触发 `TriggerZombieRestart` 无感重建隧道；
  - 内置严格防误杀保护：未配置 `keep_alive_url` 自动豁免、新连接自动清空历史心跳时间戳、系统休眠唤醒后保留 20 秒宽限期（交由主动 SOCKS5 探活判定，探活通过后同步刷新心跳基准时间）。

---

## v2.3.0 (2026-12-01)

### 新增（内置环境体检与一键自愈引擎 `EnvDoctor`）
- **可视化「环境体检与一键修复」面板 (`EnvDoctorForm`)**：
  - 主界面右上角新增精致「环境体检」快捷胶囊（发现隐患时自动切换为红色/琥珀色角标提醒），托盘菜单同步提供入口；
  - 零管理员权限即可完成 6 项深度体检：
    1. **运行目录与写权限检查**：精准拦截新手未解压直接在压缩包 `%TEMP%` 临时目录运行或放置在无写权限目录的问题；
    2. **核心引擎完整性检查**：检测 `zju-connect.exe` 存在性与体积健康度；
    3. **本地端口与系统保留段检查**：通过原生 `iphlpapi.dll` (`GetExtendedTcpTable`) 精确识别占用 `1080/1081/1082` 的进程名与 PID，同时扫描 Windows Hyper-V/WSL 动态保留端口段 (`excludedportrange`) 冲突；
    4. **Windows 防火墙回环放行检查**：只读核验注册表当前路径的 `127.0.0.1` 放行规则，并在 VPN 运行态直接发起跨进程 SOCKS5 握手实测；
    5. **官方深信服 aTrust / EAIO 冲突检查**：检测并预警同时运行的官方驱动/守护进程；
    6. **Clash 共存与 TUN 防回环检查**：自动解析 Clash Verge `Script.js` 与服务运行时 `config.yaml`，识别 TUN 已开启却缺少 `PROCESS-NAME,zju-connect.exe,DIRECT` 的高危场景；
  - 底部内置 **「实测校内连通性」**，直接经由 `127.0.0.1:1080` 发起端到端穿透测试并汇报耗时。
- **内置瞬态提权一键自愈（零外部 `.ps1` 依赖）**：
  - `NjuVpnTray.exe` 内置 `--fix-firewall` 与 `--fix-dynamicport` 维护命令，仅在用户确认修复并同意 UAC 时瞬态提权添加仅限 `127.0.0.1` 的最小权限防火墙规则或重置 IANA 动态端口段（`49152-65535`）；
  - Clash 脚本处理支持智能分流：检测到默认空模板时可二次确认后一键自动注入，检测到用户已有自定义脚本时则安全复制到剪贴板并打开目录，绝不覆盖用户配置。
- **后台静默哨兵与端口绑定熔断**：
  - 启动首秒静默识别压缩包临时目录与 Clash TUN 缺防回环高危场景；建连 1.5s 后静默跨进程验证 `127.0.0.1:1080`，若发现防火墙静默拦截立即弹出「一键放行」；
  - 扩展熔断保护至端口绑定失败（`WSAEACCES` / `address already in use`），命中即刻停止看门狗空转并引导至「环境体检」。

---

## v2.2.1 (2026-12-01)

### 重要修复（强烈推荐升级）
- **认证失败智能熔断 (`AuthGuard`)，彻底杜绝输错密码被看门狗撞锁账号**：
  - 此前当用户输错密码（返回 `code 75500000` / `password authentication failed`）时，后台看门狗仍会按退避策略持续自动重连，短时间内耗尽 10 次机会触发南大网关 60 分钟账号锁定；
  - 新版一旦监测到密码错误、账号锁定或验证码失效，**毫秒级立即熔断看门狗与系统唤醒自动重连（0 次额外重试）**，同时精准区分瞬时网络超时（`i/o timeout` / `dial tcp`）与会话过期（`tcp tunnel authentication failed`），不误杀正常自愈；
- **GUI 醒目认证错误提示与引导**：
  - 触发认证失败时自动唤醒主窗口，顶部状态胶囊切换为红色错误态（解析展示剩余尝试次数或账号解锁剩余分钟数），弹窗提示并自动聚焦选中密码框方便立即修改核对；
- **防占位符误连保护**：启动读取 `config.toml` 时自动忽略未修改的示例占位符（如 `你的南大学工号`），避免误发起无效登录。

---

## v2.2.0 (2026-11-28)

### 新增（真正开箱一键即用）
- **Release 开箱即用完整包**：`nju-connect-v2.2.0-win-x64.zip` 直接内置经过 SHA-256 校验的官方原版 `zju-connect.exe (v1.3.1)` 及完整 AGPL-3.0 合规声明，解压双击即可登录，不再需要用户单独前往上游仓库下载重命名；
- **内置核心引擎自动引导器 (`CoreDownloader`)**：即便只下载单文件 `NjuVpnTray.exe` 或源码自行编译，首次连接检测到缺少 `zju-connect.exe` 时会自动从 GitHub 官方源（附多国内加速镜像容灾）拉取压缩包，原生 `.NET ZipArchive` 解压、强制校验 SHA-256 与 PE 文件头后自动无缝发起 VPN 连接，GUI 顶部胶囊与日志栏实时呈现下载进度；
- **编译脚本增强与自动发布流水线**：`build.ps1` 新增 `-FetchCore` 可选开关，新增 `.github/workflows/release.yml` 实现打标签后自动在云端编译并打包开箱即用 Release；
- **开源合规文档完善**：新增 `THIRD_PARTY_NOTICES.md` 与 `licenses/zju-connect-AGPL-3.0.txt`，清晰界定 MIT 控制面板与 AGPL-3.0 独立子进程的聚合边界。

---

## v2.1.0 (2026-11-28)

### 新增
- **原生高颜值 GUI 启动与控制面板**：在单文件 `NjuVpnTray.exe` 中内建南大紫现代卡片式图形界面，支持高 DPI 清晰渲染、Windows 11 原生圆角与阴影、无边框拖拽；
- **图形化账号认证与凭据管理**：支持输入/修改学工号与密码、密码显隐切换、勾选记住密码安全回写 `config.toml`（完整保留注释、`device_id`、`keep_alive_url` 等配置项，兼容含特殊符号密码）；
- **内嵌短信二次验证卡片**：需要短信认证时自动播放提示音、唤醒主窗口至前排并切换为琥珀金高亮态，自动聚焦大字居中输入框并默认附加 `$` 授信前缀；
- **底部迷你实时动态终端**：按中英文视觉宽度精确截断展示最新 2 条核心状态日志；
- **跨实例唤醒与开机静默模式**：支持 `--silent` 参数用于开机静默自启；后台常驻时再次打开程序或单击托盘图标可直接唤醒主窗口；
- **开源工程化完善**：新增 `config.example.toml`、`clash/nju-vpn-script.js`、`scripts/setup-firewall.ps1` 及全套文档。

---

## v2.0.0 (2026-11-28)

### 架构升级
- **单文件原生托盘重构 (`NjuVpnTray.exe`)**：使用 Windows 内置 `.NET Framework 4.x csc.exe` 编译为单一可执行文件，彻底替代旧版 `powershell.exe` + `pythonw.exe` (`pac_daemon.py`) + `start_tray.vbs` 四层外壳；
- **内置零权限 PAC 服务器 (`127.0.0.1:1082`)**：基于纯用户态 `TcpListener` 实现，支持 `GET`/`HEAD`，摆脱硬编码 Python 路径与 `psutil` 全进程轮询，外壳内存降幅 55%+，空闲 CPU 接近 0%；
- **新增睡眠唤醒主动探活 (`PowerModeChanged`)**：电脑休眠唤醒后 3.5s 自动经由 `1080` 发起轻量 SOCKS5 探活，隧道失效立即秒级重建；
- **新增看门狗阶梯退避策略**：连续启动失败按 `6s → 15s → 30s → 60s` 退避，断网或网关维护期间不再无限刷屏；
- **修复辅助脚本**：重写 `停止VPN.bat` 与 `一键连接南京大学VPN.bat`，彻底清除代理环境变量与残留进程。

### 关键修复
- **根治 Clash TUN ↔ `zju-connect` 无限路由死循环风暴**：在 Clash 规则最顶部置顶 `PROCESS-NAME,zju-connect.exe,DIRECT`，杜绝非南大 `10.x` 流量递归打爆系统临时端口池（WSAENOBUFS）。

---

## v1.2.0 (2026-11-25)

- **代理环境变量隔离**：启动 `zju-connect.exe` 与 `-trust-device` 时剥离 `HTTP_PROXY`/`HTTPS_PROXY` 等变量，彻底切断 KeepAlive 绕行本地 Clash `7897` 的回环依赖；
- **5 MB 自动日志轮转**：解决 `vpn.log` 长期运行无限膨胀问题；
- **最小权限回环防火墙方案**：定位并解决 Windows Public 防火墙 WFP `Query User` 静默丢弃 `127.0.0.1:1080/1081/1082` 回环连接的问题。

---

## v1.1.0 (2026-10-28)

- 新增多维僵尸隧道监测与自动静默自愈（`invalid SID` / 心跳连续 3 次失败 / 节点耗尽）；
- 固化 `device_id` 并引入登录后自动异步 `trust-device` 设备授信，解决每日短信验证问题；
- 配置 `keep_alive_url` 应用层心跳探测与 IANA 标准动态端口范围（避开 1081 端口冲突）。

---

## v1.0.0 (2026-09-16)

- 适配南京大学新版 aTrust 网关 `vpn.nju.edu.cn` (`openldap13924`)；
- 实现本地 SOCKS5 (`1080`) / HTTP (`1081`) 代理、Clash 节点隔离与独立 PAC 兜底双模分流。
