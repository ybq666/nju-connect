// Clash Verge Rev / Mihomo 扩展预处理脚本（南京大学 VPN 专属纯净版）
// 使用方法：在 Clash Verge Rev 中右键当前订阅 -> 编辑脚本 (Edit Script) -> 粘贴或合并以下逻辑

function main(config, profileName) {
  // 1. 注入本地 NJU-Connect SOCKS5 节点
  if (!config.proxies) config.proxies = [];
  if (!config.proxies.some(p => p.name === '南京大学VPN')) {
    config.proxies.unshift({
      name: '南京大学VPN',
      type: 'socks5',
      server: '127.0.0.1',
      port: 1080
    });
  }

  // 2. 注入专属「南京大学」策略组（支持一键切换 DIRECT）
  if (!config['proxy-groups']) config['proxy-groups'] = [];
  if (!config['proxy-groups'].some(g => g.name === '南京大学')) {
    config['proxy-groups'].unshift({
      name: '南京大学',
      type: 'select',
      proxies: ['南京大学VPN', 'DIRECT']
    });
  }

  // 3. 严格节点隔离：仅保留在「南京大学」组，避免混入公网自动测速组引发大量 EOF 报错
  for (const g of config['proxy-groups']) {
    if (g.name !== '南京大学' && Array.isArray(g.proxies)) {
      g.proxies = g.proxies.filter(p => p !== '南京大学VPN');
    }
  }

  // 4. 注入动态学术数据库规则集（由 NjuVpnTray 1082 端口根据服务端 clientResource 自动清洗去重提供）
  if (!config['rule-providers']) config['rule-providers'] = {};
  config['rule-providers']['nju-academic'] = {
    type: 'http',
    behavior: 'classical',
    url: 'http://127.0.0.1:1082/academic-rules.yaml',
    path: './ruleset/nju-academic-rules.yaml',
    proxy: 'DIRECT',
    interval: 86400
  };

  // 5. 注入置顶分流规则
  if (!config.rules) config.rules = [];

  // ★ 核心防回环规则（必须位于规则最顶部）：
  // 防止开启 TUN 模式后，zju-connect 判定为 DIRECT 的流量再次落入 TUN 形成无限路由死循环
  const vpnAntiLoopRules = [
    'PROCESS-NAME,zju-connect.exe,DIRECT',
    'PROCESS-NAME,NjuVpnTray.exe,DIRECT'
  ];

  // 南大校内外精细分流规则（配合 NjuVpnTray v2.4.1+ 智能 L3 + 学术库双通道）
  const njuRules = [
    // 5.1 网关自身、WebVPN 泛域名及托管在公网云邮的南大邮箱直连，节省隧道带宽并严防回环与绕路
    'DOMAIN,ztna.nju.edu.cn,DIRECT',
    'DOMAIN,vpn.nju.edu.cn,DIRECT',
    'DOMAIN,mail.nju.edu.cn,DIRECT',
    'DOMAIN-SUFFIX,atrust.nju.edu.cn,DIRECT',
    'IP-CIDR,219.219.118.0/24,DIRECT',

    // 5.2 校内私有网段、限制公网访问的教学平台与全量官方校内 IP 池 -> 走「南京大学」策略组（L3 双通道）
    'DOMAIN-KEYWORD,selearning,南京大学',
    'IP-CIDR,202.119.32.0/19,南京大学,no-resolve',
    'IP-CIDR,172.16.0.0/12,南京大学,no-resolve',
    'IP-CIDR,10.0.0.0/8,南京大学,no-resolve',
    'IP-CIDR,210.28.0.0/16,南京大学,no-resolve',
    'IP-CIDR,210.29.240.0/20,南京大学,no-resolve',
    'IP-CIDR,114.212.0.0/16,南京大学,no-resolve',
    'IP-CIDR,219.219.112.0/20,南京大学,no-resolve',
    'IP-CIDR,58.192.32.0/20,南京大学,no-resolve',
    'IP-CIDR,58.192.48.0/21,南京大学,no-resolve',
    'IP-CIDR,58.193.224.0/19,南京大学,no-resolve',
    'IP-CIDR,180.209.0.0/20,南京大学,no-resolve',
    'IP-CIDR,202.38.2.0/23,南京大学,no-resolve',

    // 5.3 其余校内域名与南大图书馆校外学术数据库（知网/万方/IEEE/ScienceDirect/Springer 等）-> 走「南京大学」策略组
    'DOMAIN-SUFFIX,nju.edu.cn,南京大学',
    'RULE-SET,nju-academic,南京大学'
  ];

  const rulesToPrepend = vpnAntiLoopRules.concat(njuRules);
  for (let i = rulesToPrepend.length - 1; i >= 0; i--) {
    const idx = config.rules.indexOf(rulesToPrepend[i]);
    if (idx !== -1) config.rules.splice(idx, 1);
    config.rules.unshift(rulesToPrepend[i]);
  }

  return config;
}
