// 南京大学校网自动分流 PAC 脚本 (NJU Auto-PAC)
function FindProxyForURL(url, host) {
    // 代理返回链：优先使用本地 HTTP 代理 1081（所有浏览器与系统完全兼容），备用 SOCKS5/SOCKS 1080
    var PROXY_NJU = "PROXY 127.0.0.1:1081; SOCKS5 127.0.0.1:1080; SOCKS 127.0.0.1:1080; DIRECT";

    // 1. 本地回环与家庭局域网 -> 直连
    if (isPlainHostName(host) ||
        shExpMatch(host, "127.*") ||
        shExpMatch(host, "localhost") ||
        shExpMatch(host, "192.168.*") ||
        isInNet(host, "192.168.0.0", "255.255.0.0")) {
        return "DIRECT";
    }

    // 2. aTrust 网关、WebVPN 泛域名与托管公网云邮的南大邮箱（严禁进 VPN 防止回环或绕路） -> 直连
    if (shExpMatch(host, "ztna.nju.edu.cn") ||
        shExpMatch(host, "vpn.nju.edu.cn") ||
        shExpMatch(host, "mail.nju.edu.cn") ||
        shExpMatch(host, "*.atrust.nju.edu.cn") ||
        isInNet(host, "219.219.118.0", "255.255.255.0")) {
        return "DIRECT";
    }

    // 3. 校内算力服务器与私有集群 (172.16.0.0/12 与 10.0.0.0/8) -> 走南大 VPN
    if (shExpMatch(host, "172.1[6-9].*") ||
        shExpMatch(host, "172.2[0-9].*") ||
        shExpMatch(host, "172.3[0-1].*") ||
        shExpMatch(host, "10.*") ||
        isInNet(host, "172.16.0.0", "255.240.0.0") ||
        isInNet(host, "10.0.0.0", "255.0.0.0")) {
        return PROXY_NJU;
    }

    // 4. 校内核心业务系统域名 -> 走南大 VPN
    if (shExpMatch(host, "authserver.nju.edu.cn") ||
        shExpMatch(host, "ehall.nju.edu.cn") ||
        shExpMatch(host, "table.nju.edu.cn") ||
        shExpMatch(host, "box.nju.edu.cn") ||
        shExpMatch(host, "git.nju.edu.cn") ||
        shExpMatch(host, "lib.nju.edu.cn") ||
        shExpMatch(host, "nic.nju.edu.cn") ||
        shExpMatch(host, "p.nju.edu.cn")) {
        return PROXY_NJU;
    }

    // 5. 校内全量官方公网 IP 段 (教学平台、表单系统、统一认证及仙林/鼓楼/苏州校区段) -> 走南大 VPN
    if (isInNet(host, "202.119.32.0", "255.255.224.0") ||
        isInNet(host, "210.28.0.0", "255.255.0.0") ||
        isInNet(host, "210.29.240.0", "255.255.240.0") ||
        isInNet(host, "114.212.0.0", "255.255.0.0") ||
        isInNet(host, "219.219.112.0", "255.255.240.0") ||
        isInNet(host, "58.192.32.0", "255.255.240.0") ||
        isInNet(host, "58.192.48.0", "255.255.248.0") ||
        isInNet(host, "58.193.224.0", "255.255.224.0") ||
        isInNet(host, "180.209.0.0", "255.255.240.0") ||
        isInNet(host, "202.38.2.0", "255.255.254.0")) {
        return PROXY_NJU;
    }

    // 6. 其他南大域名兜底 -> 走南大 VPN
    if (shExpMatch(host, "*.nju.edu.cn")) {
        return PROXY_NJU;
    }

    // 7. 国内与常规互联网网站 -> 直连
    return "DIRECT";
}
