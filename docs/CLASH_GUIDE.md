# Clash Verge Rev / Mihomo 深度联动配置指南

**NJU-Connect** 最推荐的使用方式是与 **Clash Verge Rev**（基于 Mihomo / Clash.Meta 内核）协同工作：将本地 `127.0.0.1:1080` 映射为一个专属节点，由 Clash 统一调度校内内网流量与公网/国际学术流量，实现全天候无感自动分流。

---

## 一、核心隔离原则（必读）

配置 Clash 联动时，必须同时满足以下 **两条红线**：

1. **规则最顶部置顶进程直连防回环**：
   ```yaml
   - PROCESS-NAME,zju-connect.exe,DIRECT
   - PROCESS-NAME,NjuVpnTray.exe,DIRECT
   ```
   确保开启 Clash TUN 模式时，`zju-connect.exe` 自身发起的所有出站连接（包括连往网关 `vpn.nju.edu.cn` 以及被它判定为 `DIRECT` 的 IP）永远不会再次被 TUN 劫持形成递归死循环。
2. **`南京大学VPN` 节点严禁混入公网自动测速组**：
   该节点只能存在于独立的 `南京大学` 策略组中，否则 Clash 每 5 分钟对海外测速 URL 发起的延迟测试会持续打入校内隧道并产生海量 `[SOCKS5] [E]: server: EOF` 报错。

---

## 二、方式 A：使用预处理脚本（推荐，一劳永逸）

1. 打开 **Clash Verge Rev** → 左侧栏进入 **「订阅 (Profiles)」**；
2. 右键你当前正在使用的订阅配置 → 点击 **「编辑脚本 (Edit Script)」**（或在全局扩展脚本 `Script` 中配置）；
3. 将仓库中的 [`clash/nju-vpn-script.js`](../clash/nju-vpn-script.js) 完整内容复制进去（若你已有自定义脚本，只需合并其中的节点注入、策略组清洗与置顶规则逻辑）；
4. 保存脚本并刷新/重新启用当前订阅；
5. 切换到 **「代理 (Proxies)」** 页面，确认新增了 **「南京大学」** 策略组，且已选中 **「南京大学VPN」**（需要临时关闭校内代理时，可在此一键切换为 `DIRECT`）。

---

## 三、方式 B：使用 Clash Verge UI 增强模板 (YAML)

如果你更习惯使用图形化的 Proxies / Groups / Rules 扩展模板：

### 1. Proxies 模板（前置注入节点）
```yaml
prepend:
  - name: "南京大学VPN"
    type: socks5
    server: 127.0.0.1
    port: 1080
append: []
delete: []
```

### 2. Groups 模板（前置注入专属策略组）
```yaml
prepend:
  - name: "南京大学"
    type: select
    proxies:
      - "南京大学VPN"
      - DIRECT
append: []
delete: []
```

### 3. Rules 模板（前置注入防回环、全量校内段与动态学术库规则）
```yaml
prepend:
  - 'PROCESS-NAME,zju-connect.exe,DIRECT'
  - 'PROCESS-NAME,NjuVpnTray.exe,DIRECT'
  - 'DOMAIN,ztna.nju.edu.cn,DIRECT'
  - 'DOMAIN,vpn.nju.edu.cn,DIRECT'
  - 'DOMAIN,mail.nju.edu.cn,DIRECT'
  - 'DOMAIN-SUFFIX,atrust.nju.edu.cn,DIRECT'
  - 'IP-CIDR,219.219.118.0/24,DIRECT'
  - 'DOMAIN-KEYWORD,selearning,南京大学'
  - 'IP-CIDR,202.119.32.0/19,南京大学,no-resolve'
  - 'IP-CIDR,172.16.0.0/12,南京大学,no-resolve'
  - 'IP-CIDR,10.0.0.0/8,南京大学,no-resolve'
  - 'IP-CIDR,210.28.0.0/16,南京大学,no-resolve'
  - 'IP-CIDR,210.29.240.0/20,南京大学,no-resolve'
  - 'IP-CIDR,114.212.0.0/16,南京大学,no-resolve'
  - 'IP-CIDR,219.219.112.0/20,南京大学,no-resolve'
  - 'IP-CIDR,58.192.32.0/20,南京大学,no-resolve'
  - 'IP-CIDR,58.192.48.0/21,南京大学,no-resolve'
  - 'IP-CIDR,58.193.224.0/19,南京大学,no-resolve'
  - 'IP-CIDR,180.209.0.0/20,南京大学,no-resolve'
  - 'IP-CIDR,202.38.2.0/23,南京大学,no-resolve'
  - 'DOMAIN-SUFFIX,nju.edu.cn,南京大学'
  - 'RULE-SET,nju-academic,南京大学'
append: []
delete: []
```

> **动态学术数据库规则集 (`nju-academic`)**：使用方式 A 预处理脚本会自动注入 `rule-providers.nju-academic`，直接从 `NjuVpnTray.exe` 内置 `http://127.0.0.1:1082/academic-rules.yaml` 拉取经清洗去重的南大图书馆校外学术数据库清单（知网、万方、IEEE、ScienceDirect、Springer 等），且 VPN 每次同步资源后会自动通过命名管道热刷新，无需重启 Clash。

---

## 四、验证联动是否生效

确保 `NjuVpnTray.exe` 显示 **「已连接 · 畅通」** 且状态胶囊显示 **`Clash协同`**，打开 PowerShell 测试：

```powershell
# 测试经由 Clash 混合代理访问校内认证服务
curl.exe -x http://127.0.0.1:7897 -I https://authserver.nju.edu.cn/authserver/favicon.ico

# 若已开启 Clash TUN 模式，直接无代理参数访问即可自动分流
curl.exe -I https://authserver.nju.edu.cn/authserver/favicon.ico
```

两者均返回 `HTTP/1.1 200` 即代表联动配置完全成功。
