# 更新日志 (Changelog)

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
