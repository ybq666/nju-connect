using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.IO.Compression;
using System.Media;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("NJU-Connect 南京大学校园网 VPN")]
[assembly: AssemblyDescription("南京大学校园网轻量级 aTrust VPN 图形化客户端、智能 L3 双通道、环境体检与 Clash 协同托盘")]
[assembly: AssemblyVersion("2.4.1.0")]
[assembly: AssemblyFileVersion("2.4.1.0")]

namespace NjuVpnTray
{
    #region Windows 原生 API 与系统集成

    internal static class Win32Native
    {
        [DllImport("wininet.dll", SetLastError = true)]
        private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

        [DllImport("user32.dll", CharSet = CharSet.Auto)]
        public static extern bool DestroyIcon(IntPtr handle);

        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [DllImport("user32.dll")]
        public static extern bool ReleaseCapture();

        [DllImport("user32.dll")]
        public static extern IntPtr SendMessage(IntPtr hWnd, int msg, int wParam, int lParam);

        [DllImport("user32.dll")]
        public static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("gdi32.dll", EntryPoint = "CreateRoundRectRgn")]
        public static extern IntPtr CreateRoundRectRgn(int left, int top, int right, int bottom, int widthEllipse, int heightEllipse);

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool WriteFile(
            IntPtr hFile,
            byte[] lpBuffer,
            uint nNumberOfBytesToWrite,
            out uint lpNumberOfBytesWritten,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadFile(
            IntPtr hFile,
            byte[] lpBuffer,
            uint nNumberOfBytesToRead,
            out uint lpNumberOfBytesRead,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CancelIoEx(IntPtr hFile, IntPtr lpOverlapped);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable,
            ref int dwOutBufLen,
            bool sort,
            int ipVersion,
            int tblClass,
            uint reserved);

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint state;
            public uint localAddr;
            public uint localPort;
            public uint remoteAddr;
            public uint remotePort;
            public uint owningPid;
        }

        /// <summary>
        /// 零外部命令依赖，直接通过 iphlpapi 查询本机指定监听端口对应的进程 PID（未监听返回 -1）
        /// </summary>
        public static int FindListeningTcpPid(int port)
        {
            const int AF_INET = 2;
            const int TCP_TABLE_OWNER_PID_LISTENER = 3;
            int buffSize = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref buffSize, true, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
            if (buffSize <= 0) return -1;

            IntPtr buff = Marshal.AllocHGlobal(buffSize);
            try
            {
                uint ret = GetExtendedTcpTable(buff, ref buffSize, true, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
                if (ret != 0) return -1;

                int rowCount = Marshal.ReadInt32(buff);
                int rowSize = Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));
                IntPtr rowPtr = new IntPtr(buff.ToInt64() + 4);
                for (int i = 0; i < rowCount; i++)
                {
                    MIB_TCPROW_OWNER_PID row = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCPROW_OWNER_PID));
                    int localPort = ((int)(row.localPort & 0xFF) << 8) | ((int)((row.localPort >> 8) & 0xFF));
                    if (localPort == port)
                    {
                        return (int)row.owningPid;
                    }
                    rowPtr = new IntPtr(rowPtr.ToInt64() + rowSize);
                }
            }
            catch { }
            finally
            {
                Marshal.FreeHGlobal(buff);
            }
            return -1;
        }

        public const int WM_NCLBUTTONDOWN = 0xA1;
        public const int HT_CAPTION = 0x2;

        public static void EnableHighDpi()
        {
            try { SetProcessDPIAware(); } catch { }
        }

        /// <summary>
        /// Windows 11 原生系统圆角与阴影增强（在 Win10 下静默忽略）
        /// </summary>
        public static void TryEnableWin11RoundedCorners(IntPtr hwnd)
        {
            try
            {
                int pref = 2; // DWMWCP_ROUND
                DwmSetWindowAttribute(hwnd, 33, ref pref, sizeof(int));
            }
            catch { }
        }

        public static void FlushWinINet()
        {
            try
            {
                InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
                InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
            }
            catch { }
        }

        /// <summary>
        /// 通过 Windows 命名管道向 Clash Verge / Mihomo 内核发送本地 HTTP API 请求（内置硬超时保护，防止关机或管道挂起阻塞）
        /// </summary>
        public static bool SendNamedPipeHttp(string pipePath, string method, string path, string bodyJson, string secret, out int statusCode, out string responseBody)
        {
            return SendNamedPipeHttp(pipePath, method, path, bodyJson, secret, 1500, out statusCode, out responseBody);
        }

        public static bool SendNamedPipeHttp(string pipePath, string method, string path, string bodyJson, string secret, int timeoutMs, out int statusCode, out string responseBody)
        {
            statusCode = 0;
            responseBody = "";
            if (string.IsNullOrEmpty(pipePath)) return false;

            const uint GENERIC_READ = 0x80000000;
            const uint GENERIC_WRITE = 0x40000000;
            const uint OPEN_EXISTING = 3;
            IntPtr INVALID_HANDLE = new IntPtr(-1);

            IntPtr handle = CreateFileW(pipePath, GENERIC_READ | GENERIC_WRITE, 0, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
            if (handle == IntPtr.Zero || handle == INVALID_HANDLE) return false;

            int localCode = 0;
            string localBody = "";
            bool localOk = false;
            int closed = 0;

            Thread worker = new Thread(() =>
            {
                try
                {
                    byte[] bodyBytes = string.IsNullOrEmpty(bodyJson) ? new byte[0] : Encoding.UTF8.GetBytes(bodyJson);
                    StringBuilder hdr = new StringBuilder();
                    hdr.Append(method).Append(" ").Append(path).Append(" HTTP/1.1\r\n");
                    hdr.Append("Host: localhost\r\n");
                    if (!string.IsNullOrEmpty(secret))
                    {
                        hdr.Append("Authorization: Bearer ").Append(secret).Append("\r\n");
                    }
                    hdr.Append("Content-Type: application/json\r\n");
                    hdr.Append("Content-Length: ").Append(bodyBytes.Length).Append("\r\n");
                    hdr.Append("Connection: close\r\n\r\n");

                    byte[] hdrBytes = Encoding.ASCII.GetBytes(hdr.ToString());
                    byte[] fullReq = new byte[hdrBytes.Length + bodyBytes.Length];
                    Buffer.BlockCopy(hdrBytes, 0, fullReq, 0, hdrBytes.Length);
                    if (bodyBytes.Length > 0) Buffer.BlockCopy(bodyBytes, 0, fullReq, hdrBytes.Length, bodyBytes.Length);

                    uint written;
                    if (!WriteFile(handle, fullReq, (uint)fullReq.Length, out written, IntPtr.Zero)) return;

                    using (MemoryStream ms = new MemoryStream())
                    {
                        byte[] buf = new byte[8192];
                        uint read;
                        while (ReadFile(handle, buf, (uint)buf.Length, out read, IntPtr.Zero) && read > 0)
                        {
                            ms.Write(buf, 0, (int)read);
                        }
                        string raw = Encoding.UTF8.GetString(ms.ToArray());
                        int sep = raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                        string head = sep >= 0 ? raw.Substring(0, sep) : raw;
                        string tail = sep >= 0 ? raw.Substring(sep + 4) : "";

                        Match sm = Regex.Match(head, @"HTTP/\d\.\d\s+(\d{3})");
                        if (sm.Success) int.TryParse(sm.Groups[1].Value, out localCode);

                        if (head.IndexOf("Transfer-Encoding: chunked", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            localBody = DecodeChunkedText(tail);
                        }
                        else
                        {
                            localBody = tail;
                        }
                        localOk = localCode > 0;
                    }
                }
                catch
                {
                    localOk = false;
                }
                finally
                {
                    if (Interlocked.Exchange(ref closed, 1) == 0)
                    {
                        try { CloseHandle(handle); } catch { }
                    }
                }
            });
            worker.IsBackground = true;
            worker.Start();

            int waitMs = timeoutMs > 100 ? timeoutMs : 1500;
            if (!worker.Join(waitMs))
            {
                try { CancelIoEx(handle, IntPtr.Zero); } catch { }
                if (Interlocked.Exchange(ref closed, 1) == 0)
                {
                    try { CloseHandle(handle); } catch { }
                }
                return false;
            }

            statusCode = localCode;
            responseBody = localBody;
            return localOk;
        }

        private static string DecodeChunkedText(string chunked)
        {
            if (string.IsNullOrEmpty(chunked)) return "";
            StringBuilder sb = new StringBuilder();
            int pos = 0;
            while (pos < chunked.Length)
            {
                int nl = chunked.IndexOf("\r\n", pos, StringComparison.Ordinal);
                if (nl < 0) break;
                string sizeHex = chunked.Substring(pos, nl - pos).Trim();
                int semi = sizeHex.IndexOf(';');
                if (semi >= 0) sizeHex = sizeHex.Substring(0, semi).Trim();
                int len;
                if (!int.TryParse(sizeHex, System.Globalization.NumberStyles.HexNumber, null, out len) || len <= 0) break;
                int dataStart = nl + 2;
                if (dataStart + len > chunked.Length) len = chunked.Length - dataStart;
                sb.Append(chunked, dataStart, len);
                pos = dataStart + len + 2;
            }
            return sb.ToString();
        }

        public static void CreateShortcut(string shortcutPath, string targetPath, string arguments, string workingDir, string iconLocation, string description)
        {
            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) return;
            object shell = Activator.CreateInstance(shellType);
            try
            {
                object sc = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { shortcutPath });
                Type scType = sc.GetType();
                scType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, sc, new object[] { targetPath });
                scType.InvokeMember("Arguments", BindingFlags.SetProperty, null, sc, new object[] { arguments ?? "" });
                scType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, sc, new object[] { workingDir });
                if (!string.IsNullOrEmpty(iconLocation))
                {
                    scType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, sc, new object[] { iconLocation });
                }
                if (!string.IsNullOrEmpty(description))
                {
                    scType.InvokeMember("Description", BindingFlags.SetProperty, null, sc, new object[] { description });
                }
                scType.InvokeMember("Save", BindingFlags.InvokeMethod, null, sc, null);
            }
            finally
            {
                try { Marshal.FinalReleaseComObject(shell); } catch { }
            }
        }

        public static bool TestLocalPortOpen(int port, int timeoutMs)
        {
            Socket sock = null;
            try
            {
                sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                sock.Blocking = false;
                try
                {
                    sock.Connect(new IPEndPoint(IPAddress.Loopback, port));
                }
                catch (SocketException ex)
                {
                    if (ex.ErrorCode != 10035) return false;
                }
                bool writable = sock.Poll(timeoutMs * 1000, SelectMode.SelectWrite);
                if (!writable) return false;
                int soError = (int)sock.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.Error);
                return soError == 0;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (sock != null)
                {
                    try { sock.Close(); } catch { }
                }
            }
        }

        public static GraphicsPath CreateRoundedRectPath(Rectangle rect, int radius)
        {
            GraphicsPath path = new GraphicsPath();
            int d = radius * 2;
            if (d <= 0)
            {
                path.AddRectangle(rect);
                return path;
            }
            if (d > rect.Width) d = rect.Width;
            if (d > rect.Height) d = rect.Height;
            path.AddArc(rect.X, rect.Y, d, d, 180, 90);
            path.AddArc(rect.Right - d, rect.Y, d, d, 270, 90);
            path.AddArc(rect.Right - d, rect.Bottom - d, d, d, 0, 90);
            path.AddArc(rect.X, rect.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }
    }

    #endregion

    #region 配置文件安全读写 (config.toml)

    internal sealed class VpnConfigData
    {
        public string Username = "";
        public string Password = "";
        public string ServerAddress = "vpn.nju.edu.cn";
        public string SocksBind = "127.0.0.1:1080";
        public string HttpBind = "127.0.0.1:1081";
        public string ServerPort = "443";
        public string ClientDataFile = "";
        public string DeviceId = "";
    }

    internal static class ConfigHelper
    {
        private static string UnescapeToml(string val)
        {
            if (string.IsNullOrEmpty(val)) return "";
            return val.Replace("\\\"", "\"").Replace("\\\\", "\\");
        }

        private static string EscapeToml(string val)
        {
            if (string.IsNullOrEmpty(val)) return "";
            return val.Replace("\\", "\\\\").Replace("\"", "\\\"");
        }

        private static string ExtractTomlString(string content, string key, string fallback)
        {
            Match m = Regex.Match(content, @"(?m)^\s*" + Regex.Escape(key) + @"\s*=\s*""((?:\\.|[^""\\])*)""");
            return m.Success ? UnescapeToml(m.Groups[1].Value) : fallback;
        }

        private static string ReplaceOrInsertTomlString(string content, string key, string value)
        {
            string escaped = EscapeToml(value);
            string pattern = @"(?m)^(\s*" + Regex.Escape(key) + @"\s*=\s*)""(?:\\.|[^""\\])*""";
            if (Regex.IsMatch(content, pattern))
            {
                return Regex.Replace(content, pattern, m => m.Groups[1].Value + "\"" + escaped + "\"", RegexOptions.None);
            }
            return key + " = \"" + escaped + "\"\r\n" + content;
        }

        public static VpnConfigData Load(string configPath)
        {
            VpnConfigData data = new VpnConfigData();
            try
            {
                if (File.Exists(configPath))
                {
                    string text = File.ReadAllText(configPath, Encoding.UTF8);
                    data.Username = ExtractTomlString(text, "username", "");
                    data.Password = ExtractTomlString(text, "password", "");
                    data.ServerAddress = ExtractTomlString(text, "server_address", "vpn.nju.edu.cn");
                    data.SocksBind = ExtractTomlString(text, "socks_bind", "127.0.0.1:1080");
                    data.HttpBind = ExtractTomlString(text, "http_bind", "127.0.0.1:1081");
                    data.ServerPort = ExtractTomlIntString(text, "server_port", "443");
                    data.ClientDataFile = ExtractTomlString(text, "client_data_file", "");
                    data.DeviceId = ExtractTomlString(text, "device_id", "");
                }
            }
            catch { }
            return data;
        }

        private static string ExtractTomlIntString(string content, string key, string fallback)
        {
            Match m = Regex.Match(content, @"(?m)^\s*" + Regex.Escape(key) + @"\s*=\s*(\d+)");
            return m.Success ? m.Groups[1].Value : fallback;
        }

        public static void SaveCredentials(string configPath, string scriptDir, string username, string password)
        {
            string text;
            if (File.Exists(configPath))
            {
                text = File.ReadAllText(configPath, Encoding.UTF8);
                text = ReplaceOrInsertTomlString(text, "username", username);
                text = ReplaceOrInsertTomlString(text, "password", password);
            }
            else
            {
                string clientDataPath = Path.Combine(scriptDir, "client_data.json").Replace("\\", "/");
                text =
                    "username = \"" + EscapeToml(username) + "\"\r\n" +
                    "password = \"" + EscapeToml(password) + "\"\r\n\r\n" +
                    "protocol = \"atrust\"\r\n" +
                    "server_address = \"vpn.nju.edu.cn\"\r\n" +
                    "server_port = 443\r\n" +
                    "disable_zju_config = true\r\n" +
                    "login_domain = \"openldap13924\"\r\n" +
                    "auth_type = \"auth/psw\"\r\n\r\n" +
                    "socks_bind = \"127.0.0.1:1080\"\r\n" +
                    "http_bind = \"127.0.0.1:1081\"\r\n\r\n" +
                    "client_data_file = \"" + clientDataPath + "\"\r\n" +
                    "keep_alive_url = \"https://authserver.nju.edu.cn/authserver/favicon.ico\"\r\n";
            }
            File.WriteAllText(configPath, text, new UTF8Encoding(false));
        }
    }

    #endregion

    #region 智能 L3 双通道、Clash 策略同步与免踢 WebVPN

    internal sealed class ClientCookieItem
    {
        public string Host = "";
        public string Scheme = "https";
        public string Name = "";
        public string Value = "";
    }

    internal enum SmartL3PrepStatus
    {
        Ready,
        SessionExpired,
        NetworkUnreachable,
        Failed
    }

    internal static class SmartL3ResourceManager
    {
        private const string AtrustUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) aTrustTray/2.4.10.50 Chrome/83.0.4103.94 Electron/9.0.2 Safari/537.36 aTrustTray-Linux-Plat-Ubuntu-x64 SPCClientType";
        public const string AcademicRulesFileName = "nju-academic-rules.yaml";

        // 严禁误纳入学术数据库分流的公共基础设施、被墙服务、通用 CDN、广告埋点、网盘与免费开放预印本
        private static readonly string[] AcademicExcludedSuffixes = new string[]
        {
            "nju.edu.cn",
            "google.com", "googleapis.com", "gstatic.com", "google-analytics.com", "googletagmanager.com", "doubleclick.net",
            "cloudflare.com", "cloudflareinsights.com", "jsdelivr.net", "unpkg.com", "fontawesome.com",
            "hotjar.com", "hotjar.io", "cookielaw.org", "onetrust.com", "osano.com", "feathr.co",
            "linkedin.com", "licdn.com", "zendesk.com", "amazonaws.com",
            "baidu.com", "gtimg.com", "qcloud.com", "bytegoofy.com", "bytescm.com", "bytedance.net", "aliyuncs.com",
            "arxiv.org"
        };

        private static readonly string[] AcademicExcludedSubstrings = new string[]
        {
            "snowplow-collector.", "googleads.", "stats.g."
        };

        // 首次冷启动尚未登录拉取 resource_l3.json 时的内置精选学术数据库规则兜底（确保 1082/academic-rules.yaml 永不 404）
        public static readonly string[] FallbackAcademicSuffixes = new string[]
        {
            "acm.org", "acs.org", "aip.org", "ams.org", "aps.org", "ascelibrary.org",
            "cas.org", "chaoxing.com", "clarivate.com", "cnki.net", "cqvip.com",
            "duxiu.com", "ebsco.com", "elsevier.com", "ieee.org", "jstor.org",
            "nature.com", "oxfordjournals.org", "proquest.com", "rsc.org",
            "sagepub.com", "sciencedirect.com", "scopus.com", "springer.com",
            "tandfonline.com", "wanfangdata.com.cn", "webofscience.com", "wiley.com"
        };

        public static readonly string[] FallbackAcademicExacts = new string[]
        {
            "academic.oup.com"
        };

        private struct Ipv4Range
        {
            public uint Start;
            public uint End;
        }

        public static string ResolveClientDataPath(string scriptDir, string configPath)
        {
            VpnConfigData cfg = ConfigHelper.Load(configPath);
            string raw = cfg.ClientDataFile;
            if (!string.IsNullOrWhiteSpace(raw))
            {
                string norm = raw.Replace('/', '\\');
                if (Path.IsPathRooted(norm)) return norm;
                return Path.GetFullPath(Path.Combine(scriptDir, norm));
            }
            return Path.Combine(scriptDir, "client_data.json");
        }

        public static bool TryReadClientSession(string scriptDir, string configPath, out string sid, out string deviceId, out List<ClientCookieItem> cookies)
        {
            sid = "";
            deviceId = "";
            cookies = new List<ClientCookieItem>();
            try
            {
                string cdPath = ResolveClientDataPath(scriptDir, configPath);
                if (!File.Exists(cdPath)) return false;

                string raw = File.ReadAllText(cdPath, Encoding.UTF8);
                JavaScriptSerializer js = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
                Dictionary<string, object> root = js.DeserializeObject(raw) as Dictionary<string, object>;
                if (root == null) return false;

                object devObj;
                if (root.TryGetValue("device_id", out devObj) && devObj != null)
                {
                    deviceId = devObj.ToString().Trim();
                }
                if (string.IsNullOrEmpty(deviceId))
                {
                    deviceId = ConfigHelper.Load(configPath).DeviceId;
                }

                object ckObj;
                if (root.TryGetValue("cookies", out ckObj))
                {
                    System.Collections.IList list = ckObj as System.Collections.IList;
                    if (list != null)
                    {
                        for (int i = 0; i < list.Count; i++)
                        {
                            Dictionary<string, object> item = list[i] as Dictionary<string, object>;
                            if (item == null) continue;
                            string name = GetDictString(item, "name");
                            string val = GetDictString(item, "value");
                            if (string.IsNullOrEmpty(name)) continue;
                            ClientCookieItem c = new ClientCookieItem
                            {
                                Host = GetDictString(item, "host"),
                                Scheme = string.IsNullOrEmpty(GetDictString(item, "scheme")) ? "https" : GetDictString(item, "scheme"),
                                Name = name,
                                Value = val
                            };
                            cookies.Add(c);
                            if (string.Equals(name, "sid", StringComparison.Ordinal)) sid = val;
                        }
                    }
                }
                return !string.IsNullOrEmpty(sid) && !string.IsNullOrEmpty(deviceId);
            }
            catch
            {
                return false;
            }
        }

        public static bool TryPrepareSmartL3(string scriptDir, string configPath, Action<string> log, out string sid, out string deviceId, out string resourceFilePath)
        {
            SmartL3PrepStatus status;
            return TryPrepareSmartL3(scriptDir, configPath, log, out sid, out deviceId, out resourceFilePath, out status) == SmartL3PrepStatus.Ready;
        }

        public static SmartL3PrepStatus TryPrepareSmartL3(string scriptDir, string configPath, Action<string> log, out string sid, out string deviceId, out string resourceFilePath, out SmartL3PrepStatus status)
        {
            resourceFilePath = Path.Combine(scriptDir, "resource_l3.json");
            status = SmartL3PrepStatus.SessionExpired;
            List<ClientCookieItem> cookies;
            if (!TryReadClientSession(scriptDir, configPath, out sid, out deviceId, out cookies) || cookies.Count == 0)
            {
                return status;
            }

            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                VpnConfigData cfg = ConfigHelper.Load(configPath);
                string serverHost = string.IsNullOrWhiteSpace(cfg.ServerAddress) ? "vpn.nju.edu.cn" : cfg.ServerAddress.Trim();
                string portSuffix = (string.IsNullOrWhiteSpace(cfg.ServerPort) || cfg.ServerPort == "443") ? "" : (":" + cfg.ServerPort);
                string baseUrl = "https://" + serverHost + portSuffix;

                StringBuilder ckSb = new StringBuilder();
                for (int i = 0; i < cookies.Count; i++)
                {
                    if (i > 0) ckSb.Append("; ");
                    ckSb.Append(cookies[i].Name).Append("=").Append(cookies[i].Value);
                }
                string cookieHeader = ckSb.ToString();

                // 1. 校验当前会话是否仍在线，并获取 CSRF Token（严格 Proxy=null 绕过代理直连网关）
                string authUrl = baseUrl + "/passport/v1/public/authConfig?clientType=SDPClient&platform=Linux&lang=en-US";
                string authJson = HttpRequestDirect(authUrl, "GET", null, cookieHeader, null, 6000);
                if (string.IsNullOrEmpty(authJson))
                {
                    status = SmartL3PrepStatus.Failed;
                    return status;
                }

                JavaScriptSerializer js = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024 };
                Dictionary<string, object> authObj = js.DeserializeObject(authJson) as Dictionary<string, object>;
                if (authObj == null || GetDictInt(authObj, "code", -1) != 0)
                {
                    status = SmartL3PrepStatus.SessionExpired;
                    return status;
                }

                Dictionary<string, object> authData = GetDict(authObj, "data");
                if (authData == null || GetDictInt(authData, "isLogin", 0) != 1)
                {
                    status = SmartL3PrepStatus.SessionExpired;
                    return status;
                }

                string csrf = GetDictString(authData, "csrf");
                if (string.IsNullOrEmpty(csrf))
                {
                    Dictionary<string, object> sec = GetDict(authData, "security");
                    if (sec != null)
                    {
                        csrf = GetDictString(sec, "csrfToken");
                        if (string.IsNullOrEmpty(csrf)) csrf = GetDictString(sec, "csrf");
                    }
                }

                // 2. 拉取服务端完整资源策略并转换为「校内 L3 + 学术库 TCP」智能双通道规则表
                string resUrl = baseUrl + "/controller/v1/user/clientResource?clientType=SDPClient&platform=Linux&lang=en-US";
                string reqBody = "{\"resourceType\":{\"sdpPolicy\":{},\"appList\":{},\"favoriteAppList\":{},\"featureCenter\":{},\"uemSpace\":{\"params\":{\"action\":\"login\"}}}}";
                Dictionary<string, string> extraHeaders = new Dictionary<string, string>();
                if (!string.IsNullOrEmpty(csrf)) extraHeaders["x-csrf-token"] = csrf;
                extraHeaders["x-sdp-traceid"] = Guid.NewGuid().ToString("N").Substring(0, 16);

                string rawResourceJson = HttpRequestDirect(resUrl, "POST", reqBody, cookieHeader, extraHeaders, 8000);
                if (string.IsNullOrEmpty(rawResourceJson))
                {
                    status = SmartL3PrepStatus.Failed;
                    return status;
                }

                string transformedJson;
                int cleanedCount;
                if (!TransformClientResourceJson(rawResourceJson, out transformedJson, out cleanedCount))
                {
                    status = SmartL3PrepStatus.Failed;
                    return status;
                }

                string tmpPath = resourceFilePath + ".tmp";
                File.WriteAllText(tmpPath, transformedJson, new UTF8Encoding(false));
                if (File.Exists(resourceFilePath))
                {
                    try { File.Delete(resourceFilePath); } catch { }
                }
                File.Move(tmpPath, resourceFilePath);

                int academicRuleCount;
                bool acadExported = ExportAcademicRulesFromJson(scriptDir, transformedJson, out academicRuleCount);

                if (log != null)
                {
                    string extra = acadExported ? ("，同步导出学术库分流规则 " + academicRuleCount + " 条") : "";
                    log("[SmartL3] 已生成「校内全量 L3 + 学术数据库 TCP」双通道资源表（清理冲突校内静态条目 " + cleanedCount + " 条" + extra + "）");
                }
                if (acadExported)
                {
                    ClashAutoSync.TryRefreshRuleProviderAsync("nju-academic", log);
                }
                status = SmartL3PrepStatus.Ready;
                return status;
            }
            catch (WebException wex)
            {
                bool isNetErr = IsNetworkWebException(wex);
                status = isNetErr ? SmartL3PrepStatus.NetworkUnreachable : SmartL3PrepStatus.Failed;
                if (log != null)
                {
                    log(isNetErr
                        ? ("[SmartL3] 网关网络暂不可达（" + wex.Message + "），跳过本次无效重登并等待退避重试")
                        : ("[SmartL3] 预检/拉取智能资源失败，将回退常规认证启动: " + wex.Message));
                }
                return status;
            }
            catch (Exception ex)
            {
                status = SmartL3PrepStatus.Failed;
                if (log != null) log("[SmartL3] 预检/拉取智能资源失败，将回退常规认证启动: " + ex.Message);
                return status;
            }
        }

        public static bool IsNetworkWebException(WebException wex)
        {
            if (wex == null) return false;
            return wex.Status == WebExceptionStatus.Timeout ||
                   wex.Status == WebExceptionStatus.ConnectFailure ||
                   wex.Status == WebExceptionStatus.NameResolutionFailure ||
                   wex.Status == WebExceptionStatus.ConnectionClosed ||
                   wex.Status == WebExceptionStatus.KeepAliveFailure ||
                   wex.Status == WebExceptionStatus.ReceiveFailure ||
                   wex.Status == WebExceptionStatus.SendFailure;
        }

        public static bool IsExcludedAcademicHost(string rawHost)
        {
            if (string.IsNullOrWhiteSpace(rawHost)) return true;
            string h = rawHost.Trim().ToLowerInvariant();
            if (h.StartsWith("*.")) h = h.Substring(2);
            if (string.IsNullOrEmpty(h) || h.IndexOf('*') >= 0 || h.IndexOf('/') >= 0 || h.IndexOf(':') >= 0 || h.IndexOf(' ') >= 0) return true;
            if (h.IndexOf('.') < 0) return true;

            IPAddress ip;
            if (IPAddress.TryParse(h, out ip)) return true;

            for (int i = 0; i < AcademicExcludedSubstrings.Length; i++)
            {
                if (h.IndexOf(AcademicExcludedSubstrings[i], StringComparison.OrdinalIgnoreCase) >= 0) return true;
            }
            for (int i = 0; i < AcademicExcludedSuffixes.Length; i++)
            {
                string ex = AcademicExcludedSuffixes[i];
                if (string.Equals(h, ex, StringComparison.OrdinalIgnoreCase) ||
                    h.EndsWith("." + ex, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        public static bool ExtractAcademicHostsFromJson(string resourceJson, out List<string> suffixes, out List<string> exacts)
        {
            suffixes = new List<string>();
            exacts = new List<string>();
            if (string.IsNullOrWhiteSpace(resourceJson)) return false;

            try
            {
                JavaScriptSerializer js = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024 };
                Dictionary<string, object> root = js.DeserializeObject(resourceJson) as Dictionary<string, object>;
                if (root == null) return false;

                Dictionary<string, object> data = GetDict(root, "data");
                Dictionary<string, object> appList = GetDict(data, "appList");
                Dictionary<string, object> appListData = GetDict(appList, "data");
                System.Collections.IList appInfoList = GetList(appListData, "appInfo");
                if (appInfoList == null) return false;

                HashSet<string> rawSuffixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                HashSet<string> rawExacts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                for (int i = 0; i < appInfoList.Count; i++)
                {
                    Dictionary<string, object> cat = appInfoList[i] as Dictionary<string, object>;
                    System.Collections.IList apps = GetList(cat, "apps");
                    if (apps == null) continue;
                    for (int j = 0; j < apps.Count; j++)
                    {
                        Dictionary<string, object> app = apps[j] as Dictionary<string, object>;
                        if (app == null) continue;
                        if (!string.Equals(GetDictString(app, "accessModel"), "L3VPN", StringComparison.Ordinal)) continue;

                        string name = GetDictString(app, "name");
                        if (string.Equals(name, "校内全量地址", StringComparison.Ordinal) ||
                            string.Equals(name, "学术通道IP集合", StringComparison.Ordinal) ||
                            name.StartsWith("内网DNS", StringComparison.Ordinal))
                        {
                            continue;
                        }

                        System.Collections.IList addrs = GetList(app, "addressList");
                        if (addrs == null) continue;
                        for (int k = 0; k < addrs.Count; k++)
                        {
                            Dictionary<string, object> ad = addrs[k] as Dictionary<string, object>;
                            if (ad == null) continue;
                            string host = GetDictString(ad, "host").Trim().ToLowerInvariant();
                            if (IsExcludedAcademicHost(host)) continue;

                            if (host.StartsWith("*."))
                            {
                                rawSuffixes.Add(host.Substring(2));
                            }
                            else
                            {
                                rawExacts.Add(host);
                            }
                        }
                    }
                }

                // 1. 压缩冗余子后缀（例如已有 cnki.net 则剔除 sub.cnki.net）
                List<string> prunedSuffixes = new List<string>();
                foreach (string s in rawSuffixes)
                {
                    if (!HasParentSuffix(s, rawSuffixes, false)) prunedSuffixes.Add(s);
                }
                prunedSuffixes.Sort(StringComparer.OrdinalIgnoreCase);

                HashSet<string> finalSuffixSet = new HashSet<string>(prunedSuffixes, StringComparer.OrdinalIgnoreCase);

                // 2. 剔除已被 DOMAIN-SUFFIX 覆盖的精确域名
                List<string> prunedExacts = new List<string>();
                foreach (string d in rawExacts)
                {
                    if (!HasParentSuffix(d, finalSuffixSet, true)) prunedExacts.Add(d);
                }
                prunedExacts.Sort(StringComparer.OrdinalIgnoreCase);

                suffixes = prunedSuffixes;
                exacts = prunedExacts;
                return suffixes.Count > 0 || exacts.Count > 0;
            }
            catch
            {
                return false;
            }
        }

        private static bool HasParentSuffix(string domain, HashSet<string> suffixSet, bool includeSelf)
        {
            if (includeSelf && suffixSet.Contains(domain)) return true;
            int dot = domain.IndexOf('.');
            while (dot > 0 && dot < domain.Length - 1)
            {
                string parent = domain.Substring(dot + 1);
                if (suffixSet.Contains(parent)) return true;
                dot = domain.IndexOf('.', dot + 1);
            }
            return false;
        }

        public static string BuildAcademicRulesYaml(List<string> suffixes, List<string> exacts)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("# NJU-Connect 自动生成的南大图书馆校外学术数据库分流规则集 (Mihomo classical)");
            sb.AppendLine("# 已自动过滤公共 CDN / 被墙服务 / 广告埋点 / 网盘并做后缀去重");
            sb.AppendLine("payload:");
            if (suffixes != null)
            {
                for (int i = 0; i < suffixes.Count; i++)
                {
                    sb.Append("  - DOMAIN-SUFFIX,").AppendLine(suffixes[i]);
                }
            }
            if (exacts != null)
            {
                for (int i = 0; i < exacts.Count; i++)
                {
                    sb.Append("  - DOMAIN,").AppendLine(exacts[i]);
                }
            }
            return sb.ToString();
        }

        public static string GetFallbackAcademicRulesYaml()
        {
            return BuildAcademicRulesYaml(new List<string>(FallbackAcademicSuffixes), new List<string>(FallbackAcademicExacts));
        }

        public static bool ExportAcademicRulesFromJson(string scriptDir, string resourceJson, out int ruleCount)
        {
            ruleCount = 0;
            List<string> suffixes, exacts;
            if (!ExtractAcademicHostsFromJson(resourceJson, out suffixes, out exacts)) return false;

            string yaml = BuildAcademicRulesYaml(suffixes, exacts);
            string targetPath = Path.Combine(scriptDir, AcademicRulesFileName);
            string tmpPath = targetPath + ".tmp";
            File.WriteAllText(tmpPath, yaml, new UTF8Encoding(false));
            if (File.Exists(targetPath))
            {
                try { File.Delete(targetPath); } catch { }
            }
            File.Move(tmpPath, targetPath);
            ruleCount = suffixes.Count + exacts.Count;
            return true;
        }

        public static void EnsureAcademicRulesSyncedFromDisk(string scriptDir, Action<string> log)
        {
            try
            {
                string resPath = Path.Combine(scriptDir, "resource_l3.json");
                string yamlPath = Path.Combine(scriptDir, AcademicRulesFileName);
                if (!File.Exists(resPath)) return;
                if (File.Exists(yamlPath) && File.GetLastWriteTimeUtc(yamlPath) >= File.GetLastWriteTimeUtc(resPath)) return;

                string raw = File.ReadAllText(resPath, Encoding.UTF8);
                int count;
                if (ExportAcademicRulesFromJson(scriptDir, raw, out count) && log != null)
                {
                    log("[SmartL3] 已根据本地资源缓存自动生成学术数据库分流规则集 (" + count + " 条)");
                }
            }
            catch { }
        }

        public static void LoadAcademicDomainsForPac(string scriptDir, out List<string> suffixes, out List<string> exacts)
        {
            suffixes = new List<string>();
            exacts = new List<string>();
            try
            {
                string yamlPath = Path.Combine(scriptDir, AcademicRulesFileName);
                if (File.Exists(yamlPath))
                {
                    string[] lines = File.ReadAllLines(yamlPath, Encoding.UTF8);
                    for (int i = 0; i < lines.Length; i++)
                    {
                        string t = lines[i].Trim();
                        if (t.StartsWith("- DOMAIN-SUFFIX,", StringComparison.OrdinalIgnoreCase))
                        {
                            string v = t.Substring("- DOMAIN-SUFFIX,".Length).Trim();
                            if (!string.IsNullOrEmpty(v)) suffixes.Add(v);
                        }
                        else if (t.StartsWith("- DOMAIN,", StringComparison.OrdinalIgnoreCase))
                        {
                            string v = t.Substring("- DOMAIN,".Length).Trim();
                            if (!string.IsNullOrEmpty(v)) exacts.Add(v);
                        }
                    }
                }
            }
            catch { }

            if (suffixes.Count == 0 && exacts.Count == 0)
            {
                suffixes.AddRange(FallbackAcademicSuffixes);
                exacts.AddRange(FallbackAcademicExacts);
            }
        }

        private static bool TransformClientResourceJson(string rawJson, out string transformedJson, out int cleanedCount)
        {
            transformedJson = "";
            cleanedCount = 0;

            JavaScriptSerializer js = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024 };
            Dictionary<string, object> root = js.DeserializeObject(rawJson) as Dictionary<string, object>;
            if (root == null || GetDictInt(root, "code", -1) != 0) return false;

            Dictionary<string, object> data = GetDict(root, "data");
            Dictionary<string, object> appList = GetDict(data, "appList");
            Dictionary<string, object> appListData = GetDict(appList, "data");
            System.Collections.IList appInfoList = GetList(appListData, "appInfo");
            if (appInfoList == null) return false;

            List<Ipv4Range> campusRanges = new List<Ipv4Range>();
            List<Dictionary<string, object>> l3Apps = new List<Dictionary<string, object>>();

            // Pass 1: 收集全部 L3VPN 应用，并从「校内全量地址」提取校内网段、开启 L3 优先
            for (int i = 0; i < appInfoList.Count; i++)
            {
                Dictionary<string, object> cat = appInfoList[i] as Dictionary<string, object>;
                System.Collections.IList apps = GetList(cat, "apps");
                if (apps == null) continue;
                for (int j = 0; j < apps.Count; j++)
                {
                    Dictionary<string, object> app = apps[j] as Dictionary<string, object>;
                    if (app == null) continue;
                    if (!string.Equals(GetDictString(app, "accessModel"), "L3VPN", StringComparison.Ordinal)) continue;
                    l3Apps.Add(app);

                    string name = GetDictString(app, "name");
                    if (string.Equals(name, "校内全量地址", StringComparison.Ordinal))
                    {
                        app["enableTCPPrefL3"] = true;
                        System.Collections.IList addrs = GetList(app, "addressList");
                        if (addrs != null)
                        {
                            for (int k = 0; k < addrs.Count; k++)
                            {
                                Dictionary<string, object> ad = addrs[k] as Dictionary<string, object>;
                                if (ad == null) continue;
                                Ipv4Range rng;
                                if (TryParseIpv4Target(GetDictString(ad, "host"), out rng))
                                {
                                    campusRanges.Add(rng);
                                }
                            }
                        }
                    }
                    else if (name.StartsWith("内网DNS", StringComparison.Ordinal))
                    {
                        app["enableTCPPrefL3"] = true;
                    }
                }
            }

            if (campusRanges.Count == 0)
            {
                string[] fallbacks = new string[]
                {
                    "10.0.0.0/12", "10.16.0.0/12", "10.32.0.0/12", "10.48.0.0/12",
                    "114.212.0.0/16", "172.16.0.0/12", "180.209.0.0/20",
                    "202.119.32.0/19", "210.28.128.0/20", "210.29.240.0/20",
                    "219.219.112.0/20", "58.192.32.0/20", "58.192.48.0/21", "58.193.224.0/19"
                };
                for (int f = 0; f < fallbacks.Length; f++)
                {
                    Ipv4Range rng;
                    if (TryParseIpv4Target(fallbacks[f], out rng)) campusRanges.Add(rng);
                }
            }

            // Pass 2: 其余数据库应用保持 TCP Tunnel，并剔除与校内网段重叠的静态 IP 项以免抢走 L3 匹配
            for (int i = 0; i < l3Apps.Count; i++)
            {
                Dictionary<string, object> app = l3Apps[i];
                string name = GetDictString(app, "name");
                if (string.Equals(name, "校内全量地址", StringComparison.Ordinal) ||
                    string.Equals(name, "学术通道IP集合", StringComparison.Ordinal) ||
                    name.StartsWith("内网DNS", StringComparison.Ordinal))
                {
                    continue;
                }

                app["enableTCPPrefL3"] = false;
                System.Collections.IList addrs = GetList(app, "addressList");
                if (addrs == null) continue;

                List<object> kept = new List<object>();
                for (int k = 0; k < addrs.Count; k++)
                {
                    Dictionary<string, object> ad = addrs[k] as Dictionary<string, object>;
                    if (ad == null) continue;

                    string host = GetDictString(ad, "host");
                    uint hostIp;
                    if (TryParseSingleIpv4(host, out hostIp) && IsInRanges(hostIp, campusRanges))
                    {
                        cleanedCount++;
                        continue;
                    }

                    System.Collections.IList ipList = GetList(ad, "ip");
                    if (ipList != null && ipList.Count > 0)
                    {
                        int v4Total = 0;
                        int v4Campus = 0;
                        for (int m = 0; m < ipList.Count; m++)
                        {
                            string ipStr = ipList[m] != null ? ipList[m].ToString() : "";
                            uint parsedIp;
                            if (TryParseSingleIpv4(ipStr, out parsedIp))
                            {
                                v4Total++;
                                if (IsInRanges(parsedIp, campusRanges)) v4Campus++;
                            }
                        }
                        if (v4Total > 0 && v4Campus == v4Total)
                        {
                            cleanedCount++;
                            continue;
                        }
                    }

                    kept.Add(ad);
                }
                app["addressList"] = kept.ToArray();
            }

            transformedJson = js.Serialize(root);
            return !string.IsNullOrEmpty(transformedJson);
        }

        private static bool TryParseSingleIpv4(string text, out uint ipVal)
        {
            ipVal = 0;
            if (string.IsNullOrEmpty(text)) return false;
            IPAddress addr;
            if (!IPAddress.TryParse(text.Trim(), out addr) || addr.AddressFamily != AddressFamily.InterNetwork) return false;
            byte[] b = addr.GetAddressBytes();
            ipVal = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
            return true;
        }

        private static bool TryParseIpv4Target(string text, out Ipv4Range range)
        {
            range = new Ipv4Range();
            if (string.IsNullOrWhiteSpace(text)) return false;
            string s = text.Trim();
            int slash = s.IndexOf('/');
            if (slash > 0)
            {
                uint baseIp;
                int prefix;
                if (TryParseSingleIpv4(s.Substring(0, slash), out baseIp) &&
                    int.TryParse(s.Substring(slash + 1), out prefix) && prefix >= 0 && prefix <= 32)
                {
                    uint mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
                    range.Start = baseIp & mask;
                    range.End = range.Start | (~mask);
                    return true;
                }
                return false;
            }
            int dash = s.IndexOf('-');
            if (dash > 0)
            {
                uint a, b;
                if (TryParseSingleIpv4(s.Substring(0, dash), out a) &&
                    TryParseSingleIpv4(s.Substring(dash + 1), out b) && a <= b)
                {
                    range.Start = a;
                    range.End = b;
                    return true;
                }
                return false;
            }
            uint single;
            if (TryParseSingleIpv4(s, out single))
            {
                range.Start = single;
                range.End = single;
                return true;
            }
            return false;
        }

        private static bool IsInRanges(uint ipVal, List<Ipv4Range> ranges)
        {
            for (int i = 0; i < ranges.Count; i++)
            {
                if (ipVal >= ranges[i].Start && ipVal <= ranges[i].End) return true;
            }
            return false;
        }

        private static string HttpRequestDirect(string url, string method, string body, string cookieHeader, Dictionary<string, string> headers, int timeoutMs)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = method;
            req.Proxy = null; // 严禁经由本地 Clash/PAC 防止回环
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.UserAgent = AtrustUserAgent;
            if (!string.IsNullOrEmpty(cookieHeader)) req.Headers["Cookie"] = cookieHeader;
            if (headers != null)
            {
                foreach (KeyValuePair<string, string> kv in headers)
                {
                    req.Headers[kv.Key] = kv.Value;
                }
            }
            if (body != null)
            {
                req.ContentType = "application/json;charset=utf-8";
                byte[] bytes = Encoding.UTF8.GetBytes(body);
                req.ContentLength = bytes.Length;
                using (Stream st = req.GetRequestStream())
                {
                    st.Write(bytes, 0, bytes.Length);
                }
            }
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            using (Stream rs = resp.GetResponseStream())
            using (StreamReader sr = new StreamReader(rs, Encoding.UTF8))
            {
                return sr.ReadToEnd();
            }
        }

        private static Dictionary<string, object> GetDict(Dictionary<string, object> d, string key)
        {
            if (d == null) return null;
            object val;
            return d.TryGetValue(key, out val) ? val as Dictionary<string, object> : null;
        }

        private static System.Collections.IList GetList(Dictionary<string, object> d, string key)
        {
            if (d == null) return null;
            object val;
            return d.TryGetValue(key, out val) ? val as System.Collections.IList : null;
        }

        private static string GetDictString(Dictionary<string, object> d, string key)
        {
            if (d == null) return "";
            object val;
            return (d.TryGetValue(key, out val) && val != null) ? val.ToString() : "";
        }

        private static int GetDictInt(Dictionary<string, object> d, string key, int fallback)
        {
            if (d == null) return fallback;
            object val;
            if (!d.TryGetValue(key, out val) || val == null) return fallback;
            int n;
            return int.TryParse(val.ToString(), out n) ? n : fallback;
        }
    }

    internal static class ClashAutoSync
    {
        public static void TrySetNjuGroupAsync(bool useVpn, Action<string> log)
        {
            ThreadPool.QueueUserWorkItem(_ => TrySetNjuGroup(useVpn, log));
        }

        public static void TryRefreshRuleProviderAsync(string providerName, Action<string> log)
        {
            ThreadPool.QueueUserWorkItem(_ => TryRefreshRuleProvider(providerName, log));
        }

        /// <summary>
        /// 通知正在运行的 Clash / Mihomo 内核热刷新指定 rule-provider（如 nju-academic），零重载秒生效
        /// </summary>
        public static bool TryRefreshRuleProvider(string providerName, Action<string> log)
        {
            if (string.IsNullOrWhiteSpace(providerName)) return false;
            string path = "/providers/rules/" + Uri.EscapeDataString(providerName.Trim());
            try
            {
                List<KeyValuePair<string, string>> pipes = DiscoverMihomoPipes();
                for (int i = 0; i < pipes.Count; i++)
                {
                    int code;
                    string body;
                    if (Win32Native.SendNamedPipeHttp(pipes[i].Key, "PUT", path, "", pipes[i].Value, 2500, out code, out body) &&
                        (code == 204 || code == 200))
                    {
                        if (log != null) log("[ClashSync] 已热刷新学术数据库规则集 (" + providerName + ")");
                        return true;
                    }
                }

                string httpCtrl, httpSecret;
                DiscoverMihomoHttpController(out httpCtrl, out httpSecret);
                if (!string.IsNullOrEmpty(httpCtrl) && Win32Native.TestLocalPortOpen(ExtractPort(httpCtrl, 9097), 80))
                {
                    string url = "http://" + httpCtrl + path;
                    int httpCode;
                    SendLocalHttpWithCode(url, "PUT", "", httpSecret, out httpCode);
                    if (httpCode == 204 || httpCode == 200)
                    {
                        if (log != null) log("[ClashSync] 已通过本地控制器热刷新学术数据库规则集 (" + providerName + ")");
                        return true;
                    }
                }
            }
            catch { }
            return false;
        }

        public static bool TrySetNjuGroup(bool useVpn, Action<string> log)
        {
            string target = useVpn ? "南京大学VPN" : "DIRECT";
            string encodedGroup = "%E5%8D%97%E4%BA%AC%E5%A4%A7%E5%AD%A6";
            try
            {
                // 1. 优先尝试 Clash Verge Service / 桌面本地命名管道
                List<KeyValuePair<string, string>> pipes = DiscoverMihomoPipes();
                for (int i = 0; i < pipes.Count; i++)
                {
                    string pipePath = pipes[i].Key;
                    string secret = pipes[i].Value;
                    int code;
                    string body;
                    if (!Win32Native.SendNamedPipeHttp(pipePath, "GET", "/proxies/" + encodedGroup, null, secret, out code, out body) || code != 200)
                    {
                        continue;
                    }
                    if (!GroupNeedsSwitch(body, target)) return true;

                    string putBody = "{\"name\":\"" + (useVpn ? "南京大学VPN" : "DIRECT") + "\"}";
                    int putCode;
                    string putResp;
                    if (Win32Native.SendNamedPipeHttp(pipePath, "PUT", "/proxies/" + encodedGroup, putBody, secret, out putCode, out putResp) &&
                        (putCode == 204 || putCode == 200))
                    {
                        if (log != null) log("[ClashSync] 已自动将「南京大学」策略组切换为「" + target + "」");
                        return true;
                    }
                }

                // 2. 回退 127.0.0.1:9097 REST API
                string httpCtrl, httpSecret;
                DiscoverMihomoHttpController(out httpCtrl, out httpSecret);
                if (!string.IsNullOrEmpty(httpCtrl) && Win32Native.TestLocalPortOpen(ExtractPort(httpCtrl, 9097), 80))
                {
                    string url = "http://" + httpCtrl + "/proxies/" + encodedGroup;
                    string getBody = SendLocalHttp(url, "GET", null, httpSecret);
                    if (!string.IsNullOrEmpty(getBody) && GroupNeedsSwitch(getBody, target))
                    {
                        SendLocalHttp(url, "PUT", "{\"name\":\"" + target + "\"}", httpSecret);
                        if (log != null) log("[ClashSync] 已通过本地控制器将「南京大学」策略组切换为「" + target + "」");
                    }
                    return true;
                }
            }
            catch { }
            return false;
        }

        private static bool GroupNeedsSwitch(string proxyJson, string target)
        {
            try
            {
                JavaScriptSerializer js = new JavaScriptSerializer();
                Dictionary<string, object> obj = js.DeserializeObject(proxyJson) as Dictionary<string, object>;
                if (obj == null) return false;
                object nowObj, allObj;
                string now = (obj.TryGetValue("now", out nowObj) && nowObj != null) ? nowObj.ToString() : "";
                if (string.Equals(now, target, StringComparison.Ordinal)) return false;

                System.Collections.IList all = obj.TryGetValue("all", out allObj) ? allObj as System.Collections.IList : null;
                if (all == null) return false;
                for (int i = 0; i < all.Count; i++)
                {
                    if (all[i] != null && string.Equals(all[i].ToString(), target, StringComparison.Ordinal)) return true;
                }
            }
            catch { }
            return false;
        }

        private static List<KeyValuePair<string, string>> DiscoverMihomoPipes()
        {
            List<KeyValuePair<string, string>> res = new List<KeyValuePair<string, string>>();
            HashSet<string> seenPipeAndSecret = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<KeyValuePair<string, string>> configEntries = new List<KeyValuePair<string, string>>();
            List<string> secrets = new List<string>();
            HashSet<string> seenSecrets = new HashSet<string>(StringComparer.Ordinal);

            List<string> cfgFiles = new List<string>();
            try
            {
                string svcUsers = @"C:\ProgramData\clash-verge-service\users";
                if (Directory.Exists(svcUsers))
                {
                    cfgFiles.AddRange(Directory.GetFiles(svcUsers, "config.yaml", SearchOption.AllDirectories));
                }
            }
            catch { }

            try
            {
                string clashDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "io.github.clash-verge-rev.clash-verge-rev");
                string vergeYaml = Path.Combine(clashDir, "clash-verge.yaml");
                if (File.Exists(vergeYaml)) cfgFiles.Add(vergeYaml);
                string cfgYaml = Path.Combine(clashDir, "config.yaml");
                if (File.Exists(cfgYaml)) cfgFiles.Add(cfgYaml);
            }
            catch { }

            for (int i = 0; i < cfgFiles.Count; i++)
            {
                try
                {
                    string text = File.ReadAllText(cfgFiles[i], Encoding.UTF8);
                    Match ms = Regex.Match(text, @"(?m)^\s*secret:\s*(.*)$");
                    string secret = ms.Success ? ms.Groups[1].Value.Trim().Trim('\'', '"') : "";
                    if (seenSecrets.Add(secret)) secrets.Add(secret);

                    Match mp = Regex.Match(text, @"(?m)^\s*external-controller-pipe:\s*(.+)$");
                    if (!mp.Success) continue;
                    string pipe = mp.Groups[1].Value.Trim().Trim('\'', '"');
                    if (string.IsNullOrEmpty(pipe)) continue;
                    configEntries.Add(new KeyValuePair<string, string>(pipe, secret));
                }
                catch { }
            }
            if (secrets.Count == 0) secrets.Add("");

            // 1. 先枚举当前系统中真实存活的 Mihomo / Clash 命名管道（解决 config.yaml 写 sidecar-release 但实际运行 production 管道的问题）
            try
            {
                string[] livePipes = Directory.GetFiles(@"\\.\pipe\");
                for (int i = 0; i < livePipes.Length; i++)
                {
                    string raw = livePipes[i];
                    if (string.IsNullOrEmpty(raw)) continue;
                    if (raw.IndexOf("verge-mihomo", StringComparison.OrdinalIgnoreCase) < 0 &&
                        raw.IndexOf("mihomo", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        continue;
                    }
                    string pipePath = raw.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase)
                        ? raw
                        : @"\\.\pipe\" + Path.GetFileName(raw);

                    // 优先配对与管道名后缀一致的配置 secret
                    for (int c = 0; c < configEntries.Count; c++)
                    {
                        if (seenPipeAndSecret.Add(pipePath + "|" + configEntries[c].Value))
                        {
                            res.Add(new KeyValuePair<string, string>(pipePath, configEntries[c].Value));
                        }
                    }
                    for (int s = 0; s < secrets.Count; s++)
                    {
                        if (seenPipeAndSecret.Add(pipePath + "|" + secrets[s]))
                        {
                            res.Add(new KeyValuePair<string, string>(pipePath, secrets[s]));
                        }
                    }
                }
            }
            catch { }

            // 2. 补充配置文件中记录的管道及 sidecar-release / production 兄弟管道名
            for (int i = 0; i < configEntries.Count; i++)
            {
                string pipe = configEntries[i].Key;
                string secret = configEntries[i].Value;
                if (seenPipeAndSecret.Add(pipe + "|" + secret))
                {
                    res.Add(new KeyValuePair<string, string>(pipe, secret));
                }
                if (pipe.IndexOf("-sidecar-release-", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    string alt = Regex.Replace(pipe, "-sidecar-release-", "-production-", RegexOptions.IgnoreCase);
                    if (seenPipeAndSecret.Add(alt + "|" + secret)) res.Add(new KeyValuePair<string, string>(alt, secret));
                }
            }
            return res;
        }

        private static void DiscoverMihomoHttpController(out string ctrl, out string secret)
        {
            ctrl = "127.0.0.1:9097";
            secret = "";
            try
            {
                string clashDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "io.github.clash-verge-rev.clash-verge-rev");
                string cfgYaml = Path.Combine(clashDir, "config.yaml");
                if (File.Exists(cfgYaml))
                {
                    string text = File.ReadAllText(cfgYaml, Encoding.UTF8);
                    Match mc = Regex.Match(text, @"(?m)^\s*external-controller:\s*(.+)$");
                    if (mc.Success)
                    {
                        string v = mc.Groups[1].Value.Trim().Trim('\'', '"');
                        if (!string.IsNullOrEmpty(v)) ctrl = v;
                    }
                    Match ms = Regex.Match(text, @"(?m)^\s*secret:\s*(.*)$");
                    if (ms.Success) secret = ms.Groups[1].Value.Trim().Trim('\'', '"');
                }
            }
            catch { }
        }

        private static int ExtractPort(string hostPort, int fallback)
        {
            int idx = hostPort.LastIndexOf(':');
            int p;
            return (idx >= 0 && int.TryParse(hostPort.Substring(idx + 1), out p)) ? p : fallback;
        }

        private static string SendLocalHttp(string url, string method, string body, string secret)
        {
            int code;
            return SendLocalHttpWithCode(url, method, body, secret, out code);
        }

        private static string SendLocalHttpWithCode(string url, string method, string body, string secret, out int statusCode)
        {
            statusCode = 0;
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = method;
                req.Proxy = null;
                req.Timeout = 1500;
                if (!string.IsNullOrEmpty(secret)) req.Headers["Authorization"] = "Bearer " + secret;
                if (body != null)
                {
                    req.ContentType = "application/json";
                    byte[] b = Encoding.UTF8.GetBytes(body);
                    req.ContentLength = b.Length;
                    using (Stream st = req.GetRequestStream()) st.Write(b, 0, b.Length);
                }
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    statusCode = (int)resp.StatusCode;
                    using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    {
                        return sr.ReadToEnd();
                    }
                }
            }
            catch
            {
                return "";
            }
        }
    }

    internal static class WebVpnLauncher
    {
        private static int _activeCdpPort;
        private static readonly object _launchLock = new object();

        public static string FindBrowserPath()
        {
            string[] candidates = new string[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Microsoft\Edge\Application\msedge.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Microsoft\Edge\Application\msedge.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Google\Chrome\Application\chrome.exe")
            };
            for (int i = 0; i < candidates.Length; i++)
            {
                if (!string.IsNullOrEmpty(candidates[i]) && File.Exists(candidates[i])) return candidates[i];
            }
            return "";
        }

        public static string ConvertToWebVpnUrl(string rawUrl)
        {
            string u = (rawUrl ?? "").Trim();
            if (string.IsNullOrEmpty(u)) return "https://vpn.nju.edu.cn/portal/";
            if (!u.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !u.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                u = "https://" + u;
            }
            Uri uri;
            if (!Uri.TryCreate(u, UriKind.Absolute, out uri)) return "https://vpn.nju.edu.cn/portal/";
            string host = uri.Host;
            if (host.EndsWith(".atrust.nju.edu.cn", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(host, "vpn.nju.edu.cn", StringComparison.OrdinalIgnoreCase))
            {
                return uri.AbsoluteUri;
            }
            bool isHttps = string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase);
            string encodedHost = host.Replace("-", "--").Replace(".", "-") + (isHttps ? "-s" : "") + ".atrust.nju.edu.cn";
            return "https://" + encodedHost + uri.PathAndQuery + uri.Fragment;
        }

        public static void OpenWebVpnPortalAsync(string scriptDir, string configPath, string targetUrl, Action<string> log, Action<string> onError)
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                string err;
                if (!TryOpenWebVpnWindow(scriptDir, configPath, targetUrl, log, out err))
                {
                    if (onError != null) onError(err);
                }
            });
        }

        public static bool TryOpenWebVpnWindow(string scriptDir, string configPath, string targetUrl, Action<string> log, out string errorMsg)
        {
            errorMsg = "";
            string sid, devId;
            List<ClientCookieItem> cookies;
            if (!SmartL3ResourceManager.TryReadClientSession(scriptDir, configPath, out sid, out devId, out cookies) || cookies.Count == 0)
            {
                errorMsg = "尚未检测到有效的 VPN 登录凭证 (client_data.json)，请先连接 VPN 后再打开免踢 WebVPN。";
                return false;
            }

            string browser = FindBrowserPath();
            if (string.IsNullOrEmpty(browser))
            {
                errorMsg = "未检测到 Microsoft Edge 或 Chrome 浏览器，无法创建隔离 WebVPN 免踢窗口。";
                return false;
            }

            string finalUrl = ConvertToWebVpnUrl(targetUrl);
            string profileDir = Path.Combine(scriptDir, ".webvpn_profile");
            Directory.CreateDirectory(profileDir);

            lock (_launchLock)
            {
                try
                {
                    int port = TryReuseActiveCdpPort(profileDir);
                    string wsUrl = "";

                    if (port > 0)
                    {
                        wsUrl = CreateOrFindTargetWsUrl(port, true);
                    }
                    if (string.IsNullOrEmpty(wsUrl))
                    {
                        port = AllocateFreePort();
                        string args =
                            "--user-data-dir=\"" + profileDir + "\" " +
                            "--remote-debugging-port=" + port + " " +
                            "--disable-extensions --disable-sync --no-first-run --no-default-browser-check --new-window \"about:blank\"";
                        Process.Start(new ProcessStartInfo
                        {
                            FileName = browser,
                            Arguments = args,
                            UseShellExecute = false
                        });
                        _activeCdpPort = port;

                        DateTime deadline = DateTime.UtcNow.AddSeconds(7);
                        while (DateTime.UtcNow < deadline)
                        {
                            wsUrl = CreateOrFindTargetWsUrl(port, false);
                            if (!string.IsNullOrEmpty(wsUrl)) break;
                            Thread.Sleep(200);
                        }
                    }

                    if (string.IsNullOrEmpty(wsUrl))
                    {
                        errorMsg = "连接专属浏览器调试通道失败（若已有旧 WebVPN 窗口残留，可先关闭所有专用窗口后重试）。";
                        return false;
                    }

                    InjectCookiesAndNavigate(wsUrl, cookies, finalUrl);
                    if (log != null) log("[WebVPN] 已复用当前客户端会话无感免踢打开: " + finalUrl);
                    return true;
                }
                catch (Exception ex)
                {
                    errorMsg = "启动免踢 WebVPN 窗口失败: " + ex.Message;
                    if (log != null) log("[WebVPN] " + errorMsg);
                    return false;
                }
            }
        }

        private static int TryReuseActiveCdpPort(string profileDir)
        {
            List<int> ports = new List<int>();
            if (_activeCdpPort > 0) ports.Add(_activeCdpPort);
            try
            {
                string activeFile = Path.Combine(profileDir, "DevToolsActivePort");
                if (File.Exists(activeFile))
                {
                    string[] lines = File.ReadAllLines(activeFile, Encoding.UTF8);
                    int p;
                    if (lines.Length > 0 && int.TryParse(lines[0].Trim(), out p) && p > 0 && !ports.Contains(p)) ports.Add(p);
                }
            }
            catch { }

            for (int i = 0; i < ports.Count; i++)
            {
                if (Win32Native.TestLocalPortOpen(ports[i], 120))
                {
                    string ver = LocalGet("http://127.0.0.1:" + ports[i] + "/json/version");
                    if (!string.IsNullOrEmpty(ver)) return ports[i];
                }
            }
            return 0;
        }

        private static string CreateOrFindTargetWsUrl(int port, bool createNewTab)
        {
            if (createNewTab)
            {
                string created = LocalRequest("http://127.0.0.1:" + port + "/json/new?about:blank", "PUT");
                if (string.IsNullOrEmpty(created)) created = LocalGet("http://127.0.0.1:" + port + "/json/new?about:blank");
                string wsNew = ExtractFirstWsUrl(created, false);
                if (!string.IsNullOrEmpty(wsNew)) return wsNew;
            }
            string listJson = LocalGet("http://127.0.0.1:" + port + "/json/list");
            string wsBlank = ExtractFirstWsUrl(listJson, true);
            if (!string.IsNullOrEmpty(wsBlank)) return wsBlank;
            return ExtractFirstWsUrl(listJson, false);
        }

        private static string ExtractFirstWsUrl(string json, bool blankOnly)
        {
            if (string.IsNullOrEmpty(json)) return "";
            try
            {
                JavaScriptSerializer js = new JavaScriptSerializer();
                object obj = js.DeserializeObject(json);
                Dictionary<string, object> single = obj as Dictionary<string, object>;
                if (single != null)
                {
                    object ws;
                    return (single.TryGetValue("webSocketDebuggerUrl", out ws) && ws != null) ? ws.ToString() : "";
                }
                System.Collections.IList arr = obj as System.Collections.IList;
                if (arr != null)
                {
                    for (int i = 0; i < arr.Count; i++)
                    {
                        Dictionary<string, object> item = arr[i] as Dictionary<string, object>;
                        if (item == null) continue;
                        object tp, ws, urlObj;
                        string pageUrl = (item.TryGetValue("url", out urlObj) && urlObj != null) ? urlObj.ToString() : "";
                        if (blankOnly && !string.Equals(pageUrl, "about:blank", StringComparison.OrdinalIgnoreCase)) continue;
                        if (item.TryGetValue("type", out tp) && string.Equals(tp + "", "page", StringComparison.OrdinalIgnoreCase) &&
                            item.TryGetValue("webSocketDebuggerUrl", out ws) && ws != null)
                        {
                            return ws.ToString();
                        }
                    }
                }
            }
            catch { }
            return "";
        }

        private static void InjectCookiesAndNavigate(string wsUrl, List<ClientCookieItem> cookies, string targetUrl)
        {
            JavaScriptSerializer js = new JavaScriptSerializer();
            using (ClientWebSocket ws = new ClientWebSocket())
            using (CancellationTokenSource cts = new CancellationTokenSource(8000))
            {
                try { ws.Options.Proxy = null; } catch { }
                ws.ConnectAsync(new Uri(wsUrl), cts.Token).Wait(cts.Token);
                SendWsText(ws, "{\"id\":1,\"method\":\"Network.enable\"}", cts.Token);

                int msgId = 2;
                for (int i = 0; i < cookies.Count; i++)
                {
                    ClientCookieItem c = cookies[i];
                    Dictionary<string, object> p = new Dictionary<string, object>();
                    p["name"] = c.Name;
                    p["value"] = c.Value;
                    p["domain"] = ".nju.edu.cn";
                    p["path"] = "/";
                    p["secure"] = true;
                    p["url"] = "https://vpn.nju.edu.cn/";

                    Dictionary<string, object> cmd = new Dictionary<string, object>();
                    cmd["id"] = msgId++;
                    cmd["method"] = "Network.setCookie";
                    cmd["params"] = p;
                    SendWsText(ws, js.Serialize(cmd), cts.Token);
                }

                int navId = msgId++;
                Dictionary<string, object> navParams = new Dictionary<string, object>();
                navParams["url"] = targetUrl;
                Dictionary<string, object> navCmd = new Dictionary<string, object>();
                navCmd["id"] = navId;
                navCmd["method"] = "Page.navigate";
                navCmd["params"] = navParams;
                SendWsText(ws, js.Serialize(navCmd), cts.Token);

                // 等待 Page.navigate 命令回执确认所有 setCookie 与导航请求已被内核接收
                byte[] buf = new byte[8192];
                StringBuilder msgBuf = new StringBuilder();
                string ackNeedle = "\"id\":" + navId;
                DateTime waitEnd = DateTime.UtcNow.AddMilliseconds(4000);
                while (DateTime.UtcNow < waitEnd && ws.State == WebSocketState.Open)
                {
                    WebSocketReceiveResult rr = ws.ReceiveAsync(new ArraySegment<byte>(buf), cts.Token).Result;
                    if (rr.MessageType == WebSocketMessageType.Close) break;
                    if (rr.Count > 0) msgBuf.Append(Encoding.UTF8.GetString(buf, 0, rr.Count));
                    if (rr.EndOfMessage)
                    {
                        string msg = msgBuf.ToString();
                        msgBuf.Length = 0;
                        if (msg.IndexOf(ackNeedle, StringComparison.Ordinal) >= 0) break;
                    }
                }
                try { ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "ok", CancellationToken.None).Wait(500); } catch { }
            }
        }

        private static void SendWsText(ClientWebSocket ws, string text, CancellationToken ct)
        {
            byte[] b = Encoding.UTF8.GetBytes(text);
            ws.SendAsync(new ArraySegment<byte>(b), WebSocketMessageType.Text, true, ct).Wait(ct);
        }

        private static int AllocateFreePort()
        {
            TcpListener l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return port;
        }

        private static string LocalGet(string url)
        {
            return LocalRequest(url, "GET");
        }

        private static string LocalRequest(string url, string method)
        {
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = method;
                req.Proxy = null;
                req.Timeout = 1000;
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    return sr.ReadToEnd();
                }
            }
            catch
            {
                return "";
            }
        }
    }

    #endregion

    #region 内置 PAC 分发服务与 Clash 协同

    internal sealed class PacServer : IDisposable
    {
        private const int PacPort = 1082;
        private const string RegPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        private static readonly string PacUrl = "http://127.0.0.1:" + PacPort + "/proxy.pac";

        private static readonly string FallbackPac =
            "// 南京大学校网自动分流 PAC 脚本 (NJU Auto-PAC Fallback)\r\n" +
            "function FindProxyForURL(url, host) {\r\n" +
            "    var PROXY_NJU = \"PROXY 127.0.0.1:1081; SOCKS5 127.0.0.1:1080; SOCKS 127.0.0.1:1080; DIRECT\";\r\n" +
            "    if (isPlainHostName(host) || shExpMatch(host, \"127.*\") || shExpMatch(host, \"localhost\") || shExpMatch(host, \"192.168.*\") || isInNet(host, \"192.168.0.0\", \"255.255.0.0\")) return \"DIRECT\";\r\n" +
            "    if (shExpMatch(host, \"ztna.nju.edu.cn\") || shExpMatch(host, \"vpn.nju.edu.cn\") || shExpMatch(host, \"mail.nju.edu.cn\") || shExpMatch(host, \"*.atrust.nju.edu.cn\") || isInNet(host, \"219.219.118.0\", \"255.255.255.0\")) return \"DIRECT\";\r\n" +
            "    if (shExpMatch(host, \"172.1[6-9].*\") || shExpMatch(host, \"172.2[0-9].*\") || shExpMatch(host, \"172.3[0-1].*\") || shExpMatch(host, \"10.*\") || isInNet(host, \"172.16.0.0\", \"255.240.0.0\") || isInNet(host, \"10.0.0.0\", \"255.0.0.0\")) return PROXY_NJU;\r\n" +
            "    if (shExpMatch(host, \"authserver.nju.edu.cn\") || shExpMatch(host, \"ehall.nju.edu.cn\") || shExpMatch(host, \"table.nju.edu.cn\") || shExpMatch(host, \"box.nju.edu.cn\") || shExpMatch(host, \"git.nju.edu.cn\") || shExpMatch(host, \"lib.nju.edu.cn\") || shExpMatch(host, \"nic.nju.edu.cn\") || shExpMatch(host, \"p.nju.edu.cn\")) return PROXY_NJU;\r\n" +
            "    if (isInNet(host, \"202.119.32.0\", \"255.255.224.0\") || isInNet(host, \"210.28.0.0\", \"255.255.0.0\") || isInNet(host, \"210.29.240.0\", \"255.255.240.0\") || isInNet(host, \"114.212.0.0\", \"255.255.0.0\") || isInNet(host, \"219.219.112.0\", \"255.255.240.0\") || isInNet(host, \"58.192.32.0\", \"255.255.240.0\") || isInNet(host, \"58.192.48.0\", \"255.255.248.0\") || isInNet(host, \"58.193.224.0\", \"255.255.224.0\") || isInNet(host, \"180.209.0.0\", \"255.255.240.0\") || isInNet(host, \"202.38.2.0\", \"255.255.254.0\")) return PROXY_NJU;\r\n" +
            "    if (shExpMatch(host, \"*.nju.edu.cn\")) return PROXY_NJU;\r\n" +
            "    return \"DIRECT\";\r\n" +
            "}\r\n";

        private readonly string _pacFilePath;
        private readonly string _scriptDir;
        private readonly Action<string> _logger;
        private TcpListener _listener;
        private Thread _acceptThread;
        private volatile bool _running;
        private bool _pacEnabledInReg;
        private readonly object _regLock = new object();

        public bool IsListening { get { return _running; } }

        public PacServer(string pacFilePath, Action<string> logger)
        {
            _pacFilePath = pacFilePath;
            _scriptDir = Path.GetDirectoryName(pacFilePath) ?? AppDomain.CurrentDomain.BaseDirectory;
            _logger = logger;
        }

        public void Start()
        {
            if (_running) return;
            try
            {
                _listener = new TcpListener(IPAddress.Loopback, PacPort);
                _listener.Start(16);
                _running = true;

                _acceptThread = new Thread(AcceptLoop) { IsBackground = true, Name = "PacHttpServer" };
                _acceptThread.Start();
            }
            catch (Exception ex)
            {
                _running = false;
                if (_logger != null) _logger("[PAC] 监听 127.0.0.1:" + PacPort + " 失败: " + ex.Message);
            }
        }

        private void AcceptLoop()
        {
            while (_running)
            {
                try
                {
                    TcpClient client = _listener.AcceptTcpClient();
                    ThreadPool.QueueUserWorkItem(HandleClient, client);
                }
                catch
                {
                    if (!_running) break;
                    Thread.Sleep(200);
                }
            }
        }

        private void HandleClient(object state)
        {
            using (TcpClient client = (TcpClient)state)
            {
                try
                {
                    client.ReceiveTimeout = 2000;
                    client.SendTimeout = 2000;
                    using (NetworkStream stream = client.GetStream())
                    {
                        byte[] buf = new byte[4096];
                        int totalRead = 0;
                        string reqText = "";
                        while (totalRead < buf.Length)
                        {
                            int n = stream.Read(buf, totalRead, buf.Length - totalRead);
                            if (n <= 0) break;
                            totalRead += n;
                            reqText = Encoding.ASCII.GetString(buf, 0, totalRead);
                            if (reqText.IndexOf("\r\n\r\n", StringComparison.Ordinal) >= 0) break;
                        }
                        if (totalRead <= 0) return;

                        bool isHead = reqText.StartsWith("HEAD ", StringComparison.OrdinalIgnoreCase);
                        string reqPath = ExtractRequestPath(reqText);

                        string contentType;
                        string content;
                        if (reqPath.StartsWith("/academic-rules.yaml", StringComparison.OrdinalIgnoreCase) ||
                            reqPath.StartsWith("/academic.yaml", StringComparison.OrdinalIgnoreCase))
                        {
                            contentType = "text/yaml; charset=utf-8";
                            content = LoadAcademicYamlContent();
                        }
                        else
                        {
                            contentType = "application/x-ns-proxy-autoconfig; charset=utf-8";
                            content = BuildDynamicPacContent();
                        }

                        byte[] bodyBytes = Encoding.UTF8.GetBytes(content);
                        string header =
                            "HTTP/1.1 200 OK\r\n" +
                            "Content-Type: " + contentType + "\r\n" +
                            "Cache-Control: no-cache, must-revalidate\r\n" +
                            "Content-Length: " + bodyBytes.Length + "\r\n" +
                            "Connection: close\r\n\r\n";

                        byte[] headerBytes = Encoding.ASCII.GetBytes(header);
                        stream.Write(headerBytes, 0, headerBytes.Length);
                        if (!isHead) stream.Write(bodyBytes, 0, bodyBytes.Length);
                        stream.Flush();
                        try { client.Client.Shutdown(SocketShutdown.Send); } catch { }
                    }
                }
                catch { }
            }
        }

        private static string ExtractRequestPath(string reqText)
        {
            if (string.IsNullOrEmpty(reqText)) return "/";
            int eol = reqText.IndexOf('\n');
            string firstLine = eol > 0 ? reqText.Substring(0, eol).Trim() : reqText.Trim();
            string[] parts = firstLine.Split(' ');
            if (parts.Length >= 2)
            {
                string raw = parts[1];
                int q = raw.IndexOf('?');
                return q >= 0 ? raw.Substring(0, q) : raw;
            }
            return "/";
        }

        public string LoadAcademicYamlContent()
        {
            try
            {
                string yamlPath = Path.Combine(_scriptDir, SmartL3ResourceManager.AcademicRulesFileName);
                if (File.Exists(yamlPath))
                {
                    string raw = File.ReadAllText(yamlPath, Encoding.UTF8);
                    if (!string.IsNullOrWhiteSpace(raw) && raw.IndexOf("payload:", StringComparison.Ordinal) >= 0)
                    {
                        return raw;
                    }
                }
            }
            catch { }
            return SmartL3ResourceManager.GetFallbackAcademicRulesYaml();
        }

        public string BuildDynamicPacContent()
        {
            string basePac = LoadPacContent();
            try
            {
                List<string> suffixes, exacts;
                SmartL3ResourceManager.LoadAcademicDomainsForPac(_scriptDir, out suffixes, out exacts);
                if (suffixes.Count == 0 && exacts.Count == 0) return basePac;

                int socksPort, httpPort;
                EnvDoctor.GetConfiguredPorts(_scriptDir, out socksPort, out httpPort);
                string proxyChain = "PROXY 127.0.0.1:" + httpPort + "; SOCKS5 127.0.0.1:" + socksPort + "; SOCKS 127.0.0.1:" + socksPort + "; DIRECT";

                StringBuilder sb = new StringBuilder(basePac.Length + 4096);
                sb.AppendLine(basePac);
                sb.AppendLine();
                sb.AppendLine("// === NJU-Connect 动态合并：南大图书馆校外学术数据库分流 ===");
                sb.AppendLine("var __NJU_ORIG_FIND_PROXY = FindProxyForURL;");
                sb.Append("var __NJU_ACAD_SUFFIX = [");
                for (int i = 0; i < suffixes.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    sb.Append('"').Append(suffixes[i].Replace("\\", "").Replace("\"", "")).Append('"');
                }
                sb.AppendLine("];");
                sb.Append("var __NJU_ACAD_EXACT = {");
                for (int i = 0; i < exacts.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    sb.Append('"').Append(exacts[i].Replace("\\", "").Replace("\"", "")).Append("\":1");
                }
                sb.AppendLine("};");
                sb.AppendLine("function FindProxyForURL(url, host) {");
                sb.AppendLine("    var r = __NJU_ORIG_FIND_PROXY(url, host);");
                sb.AppendLine("    if (r && r !== \"DIRECT\") return r;");
                sb.AppendLine("    var h = (host || \"\").toLowerCase();");
                sb.AppendLine("    if (!h) return r || \"DIRECT\";");
                sb.AppendLine("    if (__NJU_ACAD_EXACT[h]) return \"" + proxyChain + "\";");
                sb.AppendLine("    for (var i = 0; i < __NJU_ACAD_SUFFIX.length; i++) {");
                sb.AppendLine("        var s = __NJU_ACAD_SUFFIX[i];");
                sb.AppendLine("        if (h === s || (h.length > s.length && h.slice(-(s.length + 1)) === \".\" + s)) return \"" + proxyChain + "\";");
                sb.AppendLine("    }");
                sb.AppendLine("    return r || \"DIRECT\";");
                sb.AppendLine("}");
                return sb.ToString();
            }
            catch
            {
                return basePac;
            }
        }

        private string LoadPacContent()
        {
            try
            {
                if (File.Exists(_pacFilePath)) return File.ReadAllText(_pacFilePath, Encoding.UTF8);
            }
            catch { }
            return FallbackPac;
        }

        public void SyncSystemProxy(bool vpnConnected, bool clashRunning)
        {
            bool shouldEnable = vpnConnected && !clashRunning && _running && !Environment.HasShutdownStarted;
            lock (_regLock)
            {
                if (shouldEnable == _pacEnabledInReg) return;
                SetPacRegistry(shouldEnable);
                _pacEnabledInReg = shouldEnable;
            }
        }

        public void DisableSystemProxyForce()
        {
            lock (_regLock)
            {
                SetPacRegistry(false);
                _pacEnabledInReg = false;
            }
        }

        private void SetPacRegistry(bool enable)
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(RegPath, true))
                {
                    if (key == null) return;
                    string current = key.GetValue("AutoConfigURL", "") as string ?? "";
                    if (enable)
                    {
                        if (!string.Equals(current, PacUrl, StringComparison.OrdinalIgnoreCase))
                        {
                            key.SetValue("AutoConfigURL", PacUrl, RegistryValueKind.String);
                            key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                            Win32Native.FlushWinINet();
                            if (_logger != null) _logger("[PAC] Clash 未运行，已自动接管系统 PAC 分流: " + PacUrl);
                        }
                    }
                    else if (current.IndexOf(":" + PacPort, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        try { key.DeleteValue("AutoConfigURL", false); }
                        catch { key.SetValue("AutoConfigURL", "", RegistryValueKind.String); }
                        Win32Native.FlushWinINet();
                        if (_logger != null) _logger("[PAC] 已撤销系统 PAC 配置（让位给 Clash 或 VPN 已断开）。");
                    }
                }
            }
            catch (Exception ex)
            {
                if (_logger != null) _logger("[PAC] 更新系统代理注册表失败: " + ex.Message);
            }
        }

        public void Dispose()
        {
            _running = false;
            try { if (_listener != null) _listener.Stop(); } catch { }
            DisableSystemProxyForce();
        }
    }

    #endregion

    #region 核心引擎自动拉取与完整性校验

    /// <summary>
    /// 当程序目录缺少 zju-connect.exe 时，自动从上游官方 GitHub Releases（支持多镜像容灾与 SHA-256 强校验）下载并解压核心引擎
    /// </summary>
    internal static class CoreDownloader
    {
        public const string CoreVersion = "v1.3.1";
        private const string ExpectedAmd64Sha256 = "AEE7D8DBBF4DB98FBFF2B36D657094D95F3F6209DC3168914C62AEA01A8732BE";

        private static string GetTargetAssetName(out bool verifyAmd64Hash)
        {
            string arch = Environment.GetEnvironmentVariable("PROCESSOR_ARCHITEW6432");
            if (string.IsNullOrEmpty(arch))
            {
                arch = Environment.GetEnvironmentVariable("PROCESSOR_ARCHITECTURE") ?? "";
            }
            string upper = arch.ToUpperInvariant();
            if (upper.IndexOf("ARM64", StringComparison.Ordinal) >= 0)
            {
                verifyAmd64Hash = false;
                return "zju-connect-windows-arm64.zip";
            }
            if (upper.IndexOf("64", StringComparison.Ordinal) < 0 && !Environment.Is64BitOperatingSystem)
            {
                verifyAmd64Hash = false;
                return "zju-connect-windows-386.zip";
            }
            verifyAmd64Hash = true;
            return "zju-connect-windows-amd64.zip";
        }

        private static void EnableModernTls()
        {
            try
            {
                // 优先启用 TLS 1.2 + TLS 1.3，不兼容时回退 TLS 1.2
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | (SecurityProtocolType)12288;
            }
            catch
            {
                try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072; } catch { }
            }
        }

        private static string ComputeFileSha256(string filePath)
        {
            using (FileStream fs = File.OpenRead(filePath))
            using (SHA256Managed sha = new SHA256Managed())
            {
                byte[] hash = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++)
                {
                    sb.Append(hash[i].ToString("X2"));
                }
                return sb.ToString();
            }
        }

        private static bool HasPeHeader(string filePath)
        {
            byte[] header = new byte[2];
            using (FileStream fs = File.OpenRead(filePath))
            {
                if (fs.Read(header, 0, 2) < 2) return false;
            }
            return header[0] == 0x4D && header[1] == 0x5A; // 'M', 'Z'
        }

        public static bool EnsureCoreAvailable(
            string targetExePath,
            Action<string> log,
            Action<int, string> onProgress,
            Func<bool> shouldCancel,
            out string errorMessage)
        {
            errorMessage = "";
            if (File.Exists(targetExePath)) return true;

            EnableModernTls();

            bool verifyAmd64Hash;
            string assetName = GetTargetAssetName(out verifyAmd64Hash);
            string officialUrl = "https://github.com/Mythologyli/zju-connect/releases/download/" + CoreVersion + "/" + assetName;

            string[] candidateUrls = new string[]
            {
                officialUrl,
                "https://ghfast.top/" + officialUrl,
                "https://gh-proxy.com/" + officialUrl,
                "https://mirror.ghproxy.com/" + officialUrl
            };
            string[] sourceLabels = new string[]
            {
                "GitHub 官方源",
                "加速镜像 #1",
                "加速镜像 #2",
                "加速镜像 #3"
            };

            string targetDir = Path.GetDirectoryName(targetExePath);
            if (string.IsNullOrEmpty(targetDir)) targetDir = AppDomain.CurrentDomain.BaseDirectory;
            string tmpZip = Path.Combine(targetDir, "zju-connect.download.zip.tmp");
            string tmpExe = Path.Combine(targetDir, "zju-connect.exe.tmp");

            List<string> errors = new List<string>();

            for (int i = 0; i < candidateUrls.Length; i++)
            {
                if (shouldCancel != null && shouldCancel())
                {
                    errorMessage = "下载已取消";
                    return false;
                }

                string url = candidateUrls[i];
                string label = sourceLabels[i];
                try
                {
                    if (log != null) log("[Core] 正在从 " + label + " 获取核心引擎 (" + assetName + ")...");
                    if (onProgress != null) onProgress(0, "正在连接 " + label + "...");

                    try { if (File.Exists(tmpZip)) File.Delete(tmpZip); } catch { }
                    try { if (File.Exists(tmpExe)) File.Delete(tmpExe); } catch { }

                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                    req.UserAgent = "NJU-Connect/2.2";
                    req.Timeout = 15000;
                    req.ReadWriteTimeout = 20000;
                    req.AllowAutoRedirect = true;
                    req.MaximumAutomaticRedirections = 10;

                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    {
                        if (resp.StatusCode != HttpStatusCode.OK)
                        {
                            throw new IOException("HTTP " + (int)resp.StatusCode);
                        }

                        long totalBytes = resp.ContentLength;
                        long downloaded = 0;
                        int lastPct = -1;

                        using (Stream netStream = resp.GetResponseStream())
                        using (FileStream fs = new FileStream(tmpZip, FileMode.Create, FileAccess.Write, FileShare.None))
                        {
                            byte[] buf = new byte[32768];
                            int read;
                            while ((read = netStream.Read(buf, 0, buf.Length)) > 0)
                            {
                                if (shouldCancel != null && shouldCancel())
                                {
                                    errorMessage = "下载已取消";
                                    return false;
                                }
                                fs.Write(buf, 0, read);
                                downloaded += read;

                                if (totalBytes > 0)
                                {
                                    int pct = (int)((downloaded * 100L) / totalBytes);
                                    if (pct > 100) pct = 100;
                                    if (pct != lastPct)
                                    {
                                        lastPct = pct;
                                        if (onProgress != null) onProgress(pct, "正在下载核心 " + CoreVersion + " (" + pct + "%)");
                                    }
                                }
                                else if (onProgress != null)
                                {
                                    double mb = downloaded / (1024.0 * 1024.0);
                                    onProgress(0, "正在下载核心 (" + mb.ToString("F1") + " MB)");
                                }
                            }
                        }
                    }

                    if (onProgress != null) onProgress(100, "正在解压并校验 SHA-256...");

                    bool extracted = false;
                    using (ZipArchive archive = ZipFile.OpenRead(tmpZip))
                    {
                        foreach (ZipArchiveEntry entry in archive.Entries)
                        {
                            if (entry.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                            {
                                entry.ExtractToFile(tmpExe, true);
                                extracted = true;
                                break;
                            }
                        }
                    }

                    if (!extracted || !File.Exists(tmpExe))
                    {
                        throw new InvalidDataException("压缩包内未找到 zju-connect.exe");
                    }

                    FileInfo exeInfo = new FileInfo(tmpExe);
                    if (exeInfo.Length < 1024 * 1024 || !HasPeHeader(tmpExe))
                    {
                        throw new InvalidDataException("核心文件格式或大小异常");
                    }

                    string actualHash = ComputeFileSha256(tmpExe);
                    if (verifyAmd64Hash && !string.Equals(actualHash, ExpectedAmd64Sha256, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidDataException("SHA-256 校验失败（已拦截损坏或非官方文件）");
                    }

                    if (File.Exists(targetExePath))
                    {
                        try { File.Delete(targetExePath); } catch { }
                    }
                    File.Move(tmpExe, targetExePath);

                    if (log != null) log("[Core] 核心引擎 " + CoreVersion + " 部署完成，SHA-256 校验通过。");
                    return true;
                }
                catch (Exception ex)
                {
                    string reason = label + ": " + ex.Message;
                    errors.Add(reason);
                    if (log != null) log("[Core] " + reason);
                }
                finally
                {
                    try { if (File.Exists(tmpZip)) File.Delete(tmpZip); } catch { }
                    try { if (File.Exists(tmpExe)) File.Delete(tmpExe); } catch { }
                }
            }

            errorMessage = "自动获取核心引擎 zju-connect.exe 失败，请检查网络连接（或前往 Releases 下载内置核心的完整压缩包）。\n\n详细记录：\n" + string.Join("\n", errors.ToArray());
            return false;
        }
    }

    #endregion

    #region 环境自检与一键修复引擎 (EnvDoctor)

    internal enum CheckSeverity
    {
        Ok,
        Warn,
        Error
    }

    internal sealed class EnvCheckItem
    {
        public string Key;
        public string Title;
        public CheckSeverity Severity;
        public string Summary;
        public string Detail;
        public string ActionLabel;
        public string ActionKey;
    }

    internal static class EnvDoctor
    {
        private const string FirewallRulesRegPath = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

        public static string GetClashScriptContent(string scriptDir)
        {
            try
            {
                string localFile = Path.Combine(Path.Combine(scriptDir, "clash"), "nju-vpn-script.js");
                if (File.Exists(localFile))
                {
                    return File.ReadAllText(localFile, Encoding.UTF8);
                }
            }
            catch { }

            return
                "// Clash Verge Rev / Mihomo 扩展预处理脚本（南京大学 VPN 专属纯净版）\r\n" +
                "function main(config, profileName) {\r\n" +
                "  if (!config.proxies) config.proxies = [];\r\n" +
                "  if (!config.proxies.some(p => p.name === '南京大学VPN')) {\r\n" +
                "    config.proxies.unshift({ name: '南京大学VPN', type: 'socks5', server: '127.0.0.1', port: 1080 });\r\n" +
                "  }\r\n" +
                "  if (!config['proxy-groups']) config['proxy-groups'] = [];\r\n" +
                "  if (!config['proxy-groups'].some(g => g.name === '南京大学')) {\r\n" +
                "    config['proxy-groups'].unshift({ name: '南京大学', type: 'select', proxies: ['南京大学VPN', 'DIRECT'] });\r\n" +
                "  }\r\n" +
                "  for (const g of config['proxy-groups']) {\r\n" +
                "    if (g.name !== '南京大学' && Array.isArray(g.proxies)) {\r\n" +
                "      g.proxies = g.proxies.filter(p => p !== '南京大学VPN');\r\n" +
                "    }\r\n" +
                "  }\r\n" +
                "  if (!config['rule-providers']) config['rule-providers'] = {};\r\n" +
                "  config['rule-providers']['nju-academic'] = {\r\n" +
                "    type: 'http',\r\n" +
                "    behavior: 'classical',\r\n" +
                "    url: 'http://127.0.0.1:1082/academic-rules.yaml',\r\n" +
                "    path: './ruleset/nju-academic-rules.yaml',\r\n" +
                "    proxy: 'DIRECT',\r\n" +
                "    interval: 86400\r\n" +
                "  };\r\n" +
                "  if (!config.rules) config.rules = [];\r\n" +
                "  const rulesToPrepend = [\r\n" +
                "    'PROCESS-NAME,zju-connect.exe,DIRECT',\r\n" +
                "    'PROCESS-NAME,NjuVpnTray.exe,DIRECT',\r\n" +
                "    'DOMAIN,ztna.nju.edu.cn,DIRECT',\r\n" +
                "    'DOMAIN,vpn.nju.edu.cn,DIRECT',\r\n" +
                "    'DOMAIN,mail.nju.edu.cn,DIRECT',\r\n" +
                "    'DOMAIN-SUFFIX,atrust.nju.edu.cn,DIRECT',\r\n" +
                "    'IP-CIDR,219.219.118.0/24,DIRECT',\r\n" +
                "    'DOMAIN-KEYWORD,selearning,南京大学',\r\n" +
                "    'IP-CIDR,202.119.32.0/19,南京大学,no-resolve',\r\n" +
                "    'IP-CIDR,172.16.0.0/12,南京大学,no-resolve',\r\n" +
                "    'IP-CIDR,10.0.0.0/8,南京大学,no-resolve',\r\n" +
                "    'IP-CIDR,210.28.0.0/16,南京大学,no-resolve',\r\n" +
                "    'IP-CIDR,210.29.240.0/20,南京大学,no-resolve',\r\n" +
                "    'IP-CIDR,114.212.0.0/16,南京大学,no-resolve',\r\n" +
                "    'IP-CIDR,219.219.112.0/20,南京大学,no-resolve',\r\n" +
                "    'IP-CIDR,58.192.32.0/20,南京大学,no-resolve',\r\n" +
                "    'IP-CIDR,58.192.48.0/21,南京大学,no-resolve',\r\n" +
                "    'IP-CIDR,58.193.224.0/19,南京大学,no-resolve',\r\n" +
                "    'IP-CIDR,180.209.0.0/20,南京大学,no-resolve',\r\n" +
                "    'IP-CIDR,202.38.2.0/23,南京大学,no-resolve',\r\n" +
                "    'DOMAIN-SUFFIX,nju.edu.cn,南京大学',\r\n" +
                "    'RULE-SET,nju-academic,南京大学'\r\n" +
                "  ];\r\n" +
                "  for (let i = rulesToPrepend.length - 1; i >= 0; i--) {\r\n" +
                "    const idx = config.rules.indexOf(rulesToPrepend[i]);\r\n" +
                "    if (idx !== -1) config.rules.splice(idx, 1);\r\n" +
                "    config.rules.unshift(rulesToPrepend[i]);\r\n" +
                "  }\r\n" +
                "  return config;\r\n" +
                "}\r\n";
        }

        public static bool IsRunningInTempDirectory(string dir)
        {
            if (string.IsNullOrEmpty(dir)) return false;
            string norm = dir.TrimEnd('\\') + "\\";
            try
            {
                string sysTemp = Path.GetTempPath().TrimEnd('\\') + "\\";
                if (norm.StartsWith(sysTemp, StringComparison.OrdinalIgnoreCase)) return true;
            }
            catch { }
            return norm.IndexOf(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   norm.IndexOf(@"\Rar$", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   norm.IndexOf(@"\7zO", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   norm.IndexOf(@"\Temp1_", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        public static bool IsDirectoryWritable(string dir)
        {
            try
            {
                string probe = Path.Combine(dir, ".nju_write_probe_" + Process.GetCurrentProcess().Id + ".tmp");
                File.WriteAllText(probe, "ok");
                File.Delete(probe);
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static bool TestSocks5Greeting(int port, int timeoutMs)
        {
            try
            {
                using (TcpClient c = new TcpClient())
                {
                    IAsyncResult ar = c.BeginConnect(IPAddress.Loopback, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) return false;
                    c.EndConnect(ar);
                    c.ReceiveTimeout = timeoutMs;
                    c.SendTimeout = timeoutMs;
                    using (NetworkStream ns = c.GetStream())
                    {
                        ns.Write(new byte[] { 0x05, 0x01, 0x00 }, 0, 3);
                        byte[] resp = new byte[2];
                        int n = ns.Read(resp, 0, 2);
                        return n == 2 && resp[0] == 0x05 && resp[1] == 0x00;
                    }
                }
            }
            catch
            {
                return false;
            }
        }

        public static bool TestEndToEndTunnel(out int elapsedMs, out string detail)
        {
            return TestEndToEndTunnel(1080, out elapsedMs, out detail);
        }

        public static bool TestEndToEndTunnel(int socksPort, out int elapsedMs, out string detail)
        {
            elapsedMs = 0;
            Stopwatch sw = Stopwatch.StartNew();
            try
            {
                using (TcpClient c = new TcpClient())
                {
                    IAsyncResult ar = c.BeginConnect(IPAddress.Loopback, socksPort, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(2000))
                    {
                        detail = "连接 127.0.0.1:" + socksPort + " 超时（请确认 VPN 已连接且防火墙已放行回环端口）";
                        return false;
                    }
                    c.EndConnect(ar);
                    c.ReceiveTimeout = 6000;
                    c.SendTimeout = 4000;
                    using (NetworkStream ns = c.GetStream())
                    {
                        ns.Write(new byte[] { 0x05, 0x01, 0x00 }, 0, 3);
                        byte[] auth = new byte[2];
                        if (ns.Read(auth, 0, 2) != 2 || auth[0] != 0x05 || auth[1] != 0x00)
                        {
                            detail = "127.0.0.1:" + socksPort + " 未响应标准 SOCKS5 协议（端口可能被其他软件占用）";
                            return false;
                        }
                        byte[] host = Encoding.ASCII.GetBytes("authserver.nju.edu.cn");
                        byte[] req = new byte[4 + 1 + host.Length + 2];
                        req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03;
                        req[4] = (byte)host.Length;
                        Buffer.BlockCopy(host, 0, req, 5, host.Length);
                        req[req.Length - 2] = 0x01;
                        req[req.Length - 1] = 0xBB; // 443
                        ns.Write(req, 0, req.Length);

                        byte[] rep = new byte[10];
                        int n = ns.Read(rep, 0, rep.Length);
                        sw.Stop();
                        elapsedMs = (int)sw.ElapsedMilliseconds;
                        if (n >= 2 && rep[0] == 0x05 && rep[1] == 0x00)
                        {
                            detail = "成功经由 127.0.0.1:" + socksPort + " 穿透至 authserver.nju.edu.cn:443（耗时 " + elapsedMs + " ms）";
                            return true;
                        }
                        detail = "SOCKS5 代理拒绝或上游隧道未建立（返回码 0x" + (n >= 2 ? rep[1].ToString("X2") : "FF") + "）";
                        return false;
                    }
                }
            }
            catch (Exception ex)
            {
                sw.Stop();
                elapsedMs = (int)sw.ElapsedMilliseconds;
                detail = "隧道探活失败：" + ex.Message;
                return false;
            }
        }

        public static void GetConfiguredPorts(string scriptDir, out int socksPort, out int httpPort)
        {
            socksPort = 1080;
            httpPort = 1081;
            try
            {
                string cfgPath = Path.Combine(scriptDir, "config.toml");
                if (!File.Exists(cfgPath)) return;
                string raw = File.ReadAllText(cfgPath, Encoding.UTF8);
                Match ms = Regex.Match(raw, @"(?m)^\s*socks_bind\s*=\s*""[^"":]*:(\d+)""");
                if (ms.Success)
                {
                    int p;
                    if (int.TryParse(ms.Groups[1].Value, out p) && p > 0 && p <= 65535) socksPort = p;
                }
                Match mh = Regex.Match(raw, @"(?m)^\s*http_bind\s*=\s*""[^"":]*:(\d+)""");
                if (mh.Success)
                {
                    int p;
                    if (int.TryParse(mh.Groups[1].Value, out p) && p > 0 && p <= 65535) httpPort = p;
                }
            }
            catch { }
        }

        private static string RunHiddenCommand(string fileName, string arguments, out int exitCode)
        {
            exitCode = -1;
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = fileName,
                    Arguments = arguments,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadToEnd() + "\n" + p.StandardError.ReadToEnd();
                    if (!p.WaitForExit(8000))
                    {
                        try { p.Kill(); } catch { }
                        return output;
                    }
                    exitCode = p.ExitCode;
                    return output;
                }
            }
            catch (Exception ex)
            {
                return ex.Message;
            }
        }

        private static bool IsPortExcludedByWindows(int[] targetPorts, out List<int> blockedPorts)
        {
            blockedPorts = new List<int>();
            int code;
            string outText = RunHiddenCommand("netsh.exe", "int ipv4 show excludedportrange protocol=tcp", out code);
            if (string.IsNullOrEmpty(outText)) return false;

            MatchCollection matches = Regex.Matches(outText, @"(?m)^\s*(\d+)\s+(\d+)");
            foreach (Match m in matches)
            {
                int startP, endP;
                if (int.TryParse(m.Groups[1].Value, out startP) && int.TryParse(m.Groups[2].Value, out endP))
                {
                    for (int i = 0; i < targetPorts.Length; i++)
                    {
                        int tp = targetPorts[i];
                        if (tp >= startP && tp <= endP && !blockedPorts.Contains(tp))
                        {
                            blockedPorts.Add(tp);
                        }
                    }
                }
            }
            return blockedPorts.Count > 0;
        }

        private static string GetProcessNameSafe(int pid)
        {
            if (pid <= 0) return "";
            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    return p.ProcessName;
                }
            }
            catch
            {
                return "PID=" + pid;
            }
        }

        private static void InspectFirewallRegistry(string scriptDir, out bool hasZjuAllow, out bool hasTrayAllow, out bool hasLoopbackBlocker, out bool anyProfileEnabled)
        {
            hasZjuAllow = false;
            hasTrayAllow = false;
            hasLoopbackBlocker = false;
            anyProfileEnabled = false;

            string zjuPath = Path.Combine(scriptDir, "zju-connect.exe");
            string trayPath = Path.Combine(scriptDir, "NjuVpnTray.exe");

            try
            {
                string[] profiles = new string[]
                {
                    @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
                    @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
                    @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile"
                };
                for (int i = 0; i < profiles.Length; i++)
                {
                    using (RegistryKey pk = Registry.LocalMachine.OpenSubKey(profiles[i], false))
                    {
                        if (pk != null)
                        {
                            object v = pk.GetValue("EnableFirewall");
                            if (v != null && Convert.ToInt32(v) != 0) anyProfileEnabled = true;
                        }
                    }
                }
            }
            catch { anyProfileEnabled = true; }

            try
            {
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(FirewallRulesRegPath, false))
                {
                    if (rk == null) return;
                    string[] names = rk.GetValueNames();
                    for (int i = 0; i < names.Length; i++)
                    {
                        string val = rk.GetValue(names[i]) as string;
                        if (string.IsNullOrEmpty(val)) continue;

                        if (val.IndexOf("codex_sandbox_offline_block_loopback", StringComparison.OrdinalIgnoreCase) >= 0 &&
                            val.IndexOf("Active=TRUE", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            hasLoopbackBlocker = true;
                        }

                        if (val.IndexOf("Action=Allow", StringComparison.OrdinalIgnoreCase) >= 0 &&
                            val.IndexOf("Active=TRUE", StringComparison.OrdinalIgnoreCase) >= 0 &&
                            val.IndexOf("Dir=In", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            if (val.IndexOf(zjuPath, StringComparison.OrdinalIgnoreCase) >= 0) hasZjuAllow = true;
                            if (val.IndexOf(trayPath, StringComparison.OrdinalIgnoreCase) >= 0) hasTrayAllow = true;
                        }
                    }
                }
            }
            catch { }
        }

        private static bool IsClashDetected(out string clashDir, out string scriptJsPath, out bool scriptIsDefaultBlank, out bool hasNode1080, out bool hasAntiLoop, out bool tunEnabled)
        {
            clashDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "io.github.clash-verge-rev.clash-verge-rev");
            scriptJsPath = Path.Combine(Path.Combine(clashDir, "profiles"), "Script.js");
            scriptIsDefaultBlank = false;
            hasNode1080 = false;
            hasAntiLoop = false;
            tunEnabled = false;

            bool portOpen = Win32Native.TestLocalPortOpen(7897, 80);
            bool procRunning = false;
            try
            {
                Process[] procs = Process.GetProcesses();
                for (int i = 0; i < procs.Length; i++)
                {
                    try
                    {
                        string pn = procs[i].ProcessName;
                        if (pn.IndexOf("clash", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            pn.IndexOf("mihomo", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            procRunning = true;
                            break;
                        }
                    }
                    catch { }
                }
            }
            catch { }

            if (!portOpen && !procRunning) return false;

            // 检查全局 Script.js 是否为空模板或已配置
            try
            {
                if (File.Exists(scriptJsPath))
                {
                    string js = File.ReadAllText(scriptJsPath, Encoding.UTF8);
                    if (js.IndexOf("PROCESS-NAME,zju-connect.exe,DIRECT", StringComparison.OrdinalIgnoreCase) >= 0) hasAntiLoop = true;
                    if (js.IndexOf("1080", StringComparison.Ordinal) >= 0 && js.IndexOf("127.0.0.1", StringComparison.Ordinal) >= 0) hasNode1080 = true;

                    string compact = Regex.Replace(js, @"//[^\r\n]*", "").Trim();
                    if (compact.Length < 140 && compact.IndexOf("function main", StringComparison.Ordinal) >= 0 && compact.IndexOf("return config", StringComparison.Ordinal) >= 0)
                    {
                        scriptIsDefaultBlank = true;
                    }
                }
                else if (Directory.Exists(Path.Combine(clashDir, "profiles")))
                {
                    scriptIsDefaultBlank = true;
                }
            }
            catch { }

            // 检查 Clash Verge Service 运行时配置（最准确反映当前生效的 TUN 与规则）
            try
            {
                string svcUsers = @"C:\ProgramData\clash-verge-service\users";
                if (Directory.Exists(svcUsers))
                {
                    string[] configs = Directory.GetFiles(svcUsers, "config.yaml", SearchOption.AllDirectories);
                    for (int i = 0; i < configs.Length; i++)
                    {
                        string text = File.ReadAllText(configs[i], Encoding.UTF8);
                        if (text.IndexOf("PROCESS-NAME,zju-connect.exe,DIRECT", StringComparison.OrdinalIgnoreCase) >= 0) hasAntiLoop = true;
                        if (text.IndexOf("port: 1080", StringComparison.OrdinalIgnoreCase) >= 0 && text.IndexOf("127.0.0.1", StringComparison.Ordinal) >= 0) hasNode1080 = true;

                        // 判断 tun: 块内是否存在 enable: true
                        string[] lines = text.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                        bool inTun = false;
                        for (int l = 0; l < lines.Length; l++)
                        {
                            string rawLine = lines[l];
                            if (rawLine.StartsWith("tun:"))
                            {
                                inTun = true;
                                continue;
                            }
                            if (inTun)
                            {
                                if (!rawLine.StartsWith(" ") && !rawLine.StartsWith("\t"))
                                {
                                    inTun = false;
                                }
                                else if (Regex.IsMatch(rawLine, @"^\s+enable:\s*true\b", RegexOptions.IgnoreCase))
                                {
                                    tunEnabled = true;
                                }
                            }
                        }
                    }
                }
            }
            catch { }

            return true;
        }

        public static List<EnvCheckItem> RunAllChecks(string scriptDir, bool vpnRunning)
        {
            List<EnvCheckItem> list = new List<EnvCheckItem>();

            // 1. 运行目录与写权限
            bool inTemp = IsRunningInTempDirectory(scriptDir);
            bool writable = IsDirectoryWritable(scriptDir);
            if (inTemp)
            {
                list.Add(new EnvCheckItem
                {
                    Key = "dir_writable",
                    Title = "运行目录检查",
                    Severity = CheckSeverity.Error,
                    Summary = "检测到正在压缩包临时目录直接运行，关闭后配置会丢失",
                    Detail = "当前目录：" + scriptDir + "\n请先完整解压到固定英文目录（如 D:\\nju-connect）后再运行。",
                    ActionLabel = "打开目录",
                    ActionKey = "open_dir"
                });
            }
            else if (!writable)
            {
                list.Add(new EnvCheckItem
                {
                    Key = "dir_writable",
                    Title = "运行目录检查",
                    Severity = CheckSeverity.Error,
                    Summary = "当前目录无写入权限，无法保存 config.toml 与凭据",
                    Detail = "当前目录：" + scriptDir + "\n请将程序文件夹移动到非系统保护目录（如 D:\\nju-connect）。",
                    ActionLabel = "打开目录",
                    ActionKey = "open_dir"
                });
            }
            else
            {
                list.Add(new EnvCheckItem
                {
                    Key = "dir_writable",
                    Title = "运行目录检查",
                    Severity = CheckSeverity.Ok,
                    Summary = "路径正常且具备完整读写权限",
                    Detail = scriptDir,
                    ActionLabel = "",
                    ActionKey = ""
                });
            }

            // 2. 核心引擎检查
            string corePath = Path.Combine(scriptDir, "zju-connect.exe");
            if (File.Exists(corePath))
            {
                long sz = 0;
                try { sz = new FileInfo(corePath).Length; } catch { }
                if (sz > 1024 * 1024)
                {
                    list.Add(new EnvCheckItem
                    {
                        Key = "core_binary",
                        Title = "核心引擎 (zju-connect)",
                        Severity = CheckSeverity.Ok,
                        Summary = "核心程序已就绪 (" + (sz / (1024.0 * 1024.0)).ToString("F1") + " MB)",
                        Detail = corePath,
                        ActionLabel = "",
                        ActionKey = ""
                    });
                }
                else
                {
                    list.Add(new EnvCheckItem
                    {
                        Key = "core_binary",
                        Title = "核心引擎 (zju-connect)",
                        Severity = CheckSeverity.Error,
                        Summary = "核心程序体积异常，可能下载不完整或被误删",
                        Detail = "建议删除当前 zju-connect.exe 后重新点击「立即连接 VPN」自动拉取校验。",
                        ActionLabel = "打开目录",
                        ActionKey = "open_dir"
                    });
                }
            }
            else
            {
                list.Add(new EnvCheckItem
                {
                    Key = "core_binary",
                    Title = "核心引擎 (zju-connect)",
                    Severity = CheckSeverity.Warn,
                    Summary = "未检测到 zju-connect.exe（首次连接将自动拉取并校验）",
                    Detail = "点击主界面「立即连接 VPN」后将自动从官方源下载并校验 SHA-256。",
                    ActionLabel = "",
                    ActionKey = ""
                });
            }

            // 3. 本地端口冲突与 Windows 动态保留段（动态读取 config.toml 实际配置端口）
            int socksPort, httpPort;
            GetConfiguredPorts(scriptDir, out socksPort, out httpPort);
            int[] ports = new int[] { socksPort, httpPort, 1082 };
            string portLabel = socksPort + "/" + httpPort + "/1082";

            List<int> excludedPorts;
            bool hasExcluded = IsPortExcludedByWindows(ports, out excludedPorts);
            List<string> occupiedDesc = new List<string>();
            int selfPid = Process.GetCurrentProcess().Id;
            for (int i = 0; i < ports.Length; i++)
            {
                int p = ports[i];
                int pid = Win32Native.FindListeningTcpPid(p);
                if (pid > 0 && pid != selfPid)
                {
                    string pname = GetProcessNameSafe(pid);
                    // 正常服务态下 zju-connect 占用 socks/http、运行中的 NjuVpnTray 占用 1082 属于预期行为，不误判为端口冲突
                    bool isExpectedOwner =
                        ((p == socksPort || p == httpPort) && string.Equals(pname, "zju-connect", StringComparison.OrdinalIgnoreCase)) ||
                        (p == 1082 && string.Equals(pname, "NjuVpnTray", StringComparison.OrdinalIgnoreCase));
                    if (!isExpectedOwner)
                    {
                        occupiedDesc.Add(p + " 被 " + pname + " (PID " + pid + ") 占用");
                    }
                }
            }

            if (hasExcluded)
            {
                string ps = string.Join(", ", excludedPorts.ConvertAll(x => x.ToString()).ToArray());
                list.Add(new EnvCheckItem
                {
                    Key = "ports_check",
                    Title = "本地端口 (" + portLabel + ")",
                    Severity = CheckSeverity.Error,
                    Summary = "端口 " + ps + " 被 Windows Hyper-V/WSL 保留段封死",
                    Detail = "点击右侧「重置端口段」可将动态端口范围恢复为标准 49152-65535（重启电脑后永久生效）。",
                    ActionLabel = "重置端口段",
                    ActionKey = "fix_ports"
                });
            }
            else if (occupiedDesc.Count > 0)
            {
                list.Add(new EnvCheckItem
                {
                    Key = "ports_check",
                    Title = "本地端口 (" + portLabel + ")",
                    Severity = CheckSeverity.Error,
                    Summary = "端口冲突：" + string.Join("；", occupiedDesc.ToArray()),
                    Detail = "请关闭占用对应端口的程序，或在 config.toml 中修改 socks_bind/http_bind 端口。",
                    ActionLabel = "",
                    ActionKey = ""
                });
            }
            else
            {
                list.Add(new EnvCheckItem
                {
                    Key = "ports_check",
                    Title = "本地端口 (" + portLabel + ")",
                    Severity = CheckSeverity.Ok,
                    Summary = portLabel + " 均无外部冲突且未被系统保留段占用",
                    Detail = "",
                    ActionLabel = "",
                    ActionKey = ""
                });
            }

            // 4. Windows 防火墙回环放行检查 + 完整 SOCKS5 实测（避免半途断开触发 EOF 噪音日志）
            bool hasZjuAllow, hasTrayAllow, hasLoopbackBlocker, anyFwEnabled;
            InspectFirewallRegistry(scriptDir, out hasZjuAllow, out hasTrayAllow, out hasLoopbackBlocker, out anyFwEnabled);
            int tunnelMs = 0;
            string tunnelDetail = "";
            bool socksReachable = !vpnRunning || TestEndToEndTunnel(socksPort, out tunnelMs, out tunnelDetail);

            if (vpnRunning && !socksReachable)
            {
                list.Add(new EnvCheckItem
                {
                    Key = "firewall_loopback",
                    Title = "Windows 防火墙回环放行",
                    Severity = CheckSeverity.Error,
                    Summary = "实测 127.0.0.1:" + socksPort + " 探测失败！疑似被防火墙静默拦截",
                    Detail = tunnelDetail + "\n点击右侧「一键放行」将仅放行 127.0.0.1 本机回环端口，绝不对外网暴露。",
                    ActionLabel = "一键放行",
                    ActionKey = "fix_firewall"
                });
            }
            else if ((!hasZjuAllow || !hasTrayAllow) && (anyFwEnabled || hasLoopbackBlocker))
            {
                list.Add(new EnvCheckItem
                {
                    Key = "firewall_loopback",
                    Title = "Windows 防火墙回环放行",
                    Severity = CheckSeverity.Warn,
                    Summary = hasLoopbackBlocker
                        ? "检测到回环拦截规则且尚未为当前路径添加 127.0.0.1 放行"
                        : "尚未添加当前路径的 127.0.0.1 回环放行规则（公用 Wi-Fi 下可能超时）",
                    Detail = "建议点击右侧「一键放行 (UAC)」添加最小权限本地回环规则。",
                    ActionLabel = "一键放行",
                    ActionKey = "fix_firewall"
                });
            }
            else
            {
                list.Add(new EnvCheckItem
                {
                    Key = "firewall_loopback",
                    Title = "Windows 防火墙回环放行",
                    Severity = CheckSeverity.Ok,
                    Summary = vpnRunning ? ("已配置最小权限回环放行，127.0.0.1:" + socksPort + " 实测畅通 (" + tunnelMs + " ms)") : "已配置当前路径的 127.0.0.1 最小权限放行规则",
                    Detail = "",
                    ActionLabel = "",
                    ActionKey = ""
                });
            }

            // 5. 官方深信服 aTrust / EAIO 冲突检查（含 aTrustXtunnel）
            List<string> atrustHits = new List<string>();
            try
            {
                string[] badProcs = new string[] { "aTrustTray", "aTrustAgent", "aTrustXtunnel", "aTrustService", "eaio_service", "SangforPWEx" };
                Process[] allProcs = Process.GetProcesses();
                for (int i = 0; i < allProcs.Length; i++)
                {
                    try
                    {
                        string pn = allProcs[i].ProcessName;
                        for (int j = 0; j < badProcs.Length; j++)
                        {
                            if (string.Equals(pn, badProcs[j], StringComparison.OrdinalIgnoreCase) && !atrustHits.Contains(pn))
                            {
                                atrustHits.Add(pn);
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }

            if (atrustHits.Count > 0)
            {
                list.Add(new EnvCheckItem
                {
                    Key = "atrust_conflict",
                    Title = "官方 aTrust / EAIO 冲突检查",
                    Severity = CheckSeverity.Warn,
                    Summary = "检测到官方客户端进程正在运行：" + string.Join(", ", atrustHits.ToArray()),
                    Detail = "同时运行官方 aTrust 可能劫持全局路由或 DNS，建议退出或禁用官方客户端后再使用。",
                    ActionLabel = "",
                    ActionKey = ""
                });
            }
            else
            {
                list.Add(new EnvCheckItem
                {
                    Key = "atrust_conflict",
                    Title = "官方 aTrust / EAIO 冲突检查",
                    Severity = CheckSeverity.Ok,
                    Summary = "未检测到官方深信服 aTrust / EAIO 冲突进程",
                    Detail = "",
                    ActionLabel = "",
                    ActionKey = ""
                });
            }

            // 6. Clash 共存与 TUN 防回环检查
            string clashDir, scriptJsPath;
            bool scriptIsBlank, hasNode1080, hasAntiLoop, tunEnabled;
            bool clashActive = IsClashDetected(out clashDir, out scriptJsPath, out scriptIsBlank, out hasNode1080, out hasAntiLoop, out tunEnabled);
            if (!clashActive)
            {
                list.Add(new EnvCheckItem
                {
                    Key = "clash_coexist",
                    Title = "Clash 共存与 TUN 防回环",
                    Severity = CheckSeverity.Ok,
                    Summary = "未检测到 Clash 运行，将由内置 1082 PAC 自动接管校内分流",
                    Detail = "",
                    ActionLabel = "",
                    ActionKey = ""
                });
            }
            else if (tunEnabled && !hasAntiLoop)
            {
                list.Add(new EnvCheckItem
                {
                    Key = "clash_coexist",
                    Title = "Clash 共存与 TUN 防回环",
                    Severity = CheckSeverity.Error,
                    Summary = "高危：Clash TUN 已开启但缺少 zju-connect 防回环规则！",
                    Detail = "缺少 PROCESS-NAME,zju-connect.exe,DIRECT 极易形成无限路由死循环耗尽端口。",
                    ActionLabel = scriptIsBlank ? "一键注入" : "复制脚本",
                    ActionKey = scriptIsBlank ? "clash_inject" : "clash_copy"
                });
            }
            else if (!hasNode1080 || !hasAntiLoop)
            {
                list.Add(new EnvCheckItem
                {
                    Key = "clash_coexist",
                    Title = "Clash 共存与 TUN 防回环",
                    Severity = CheckSeverity.Warn,
                    Summary = "检测到 Clash 运行，但尚未完整配置 1080 节点或防回环脚本",
                    Detail = "未配置节点时，浏览器流量可能绕过 VPN 无法访问校内资源。",
                    ActionLabel = scriptIsBlank ? "一键注入" : "复制脚本",
                    ActionKey = scriptIsBlank ? "clash_inject" : "clash_copy"
                });
            }
            else
            {
                list.Add(new EnvCheckItem
                {
                    Key = "clash_coexist",
                    Title = "Clash 共存与 TUN 防回环",
                    Severity = CheckSeverity.Ok,
                    Summary = tunEnabled
                        ? "已配置 1080 节点与 TUN 防回环置顶规则（安全共生）"
                        : "已配置 1080 节点与防回环规则（Clash 协同模式）",
                    Detail = "",
                    ActionLabel = "",
                    ActionKey = ""
                });
            }

            return list;
        }

        public static bool ApplyLoopbackFirewallRules(string scriptDir)
        {
            string zjuExe = Path.Combine(scriptDir, "zju-connect.exe");
            string trayExe = Path.Combine(scriptDir, "NjuVpnTray.exe");

            int c1, c2, c3, c4;
            RunHiddenCommand("netsh.exe", "advfirewall firewall delete rule name=\"NJU-Connect Local Proxy (Loopback)\"", out c1);
            RunHiddenCommand("netsh.exe", "advfirewall firewall delete rule name=\"NJU-Connect PAC Daemon (Loopback)\"", out c2);

            RunHiddenCommand(
                "netsh.exe",
                "advfirewall firewall add rule name=\"NJU-Connect Local Proxy (Loopback)\" dir=in action=allow program=\"" + zjuExe + "\" protocol=TCP localip=127.0.0.1 remoteip=127.0.0.1 localport=1080,1081 enable=yes profile=any",
                out c3);

            RunHiddenCommand(
                "netsh.exe",
                "advfirewall firewall add rule name=\"NJU-Connect PAC Daemon (Loopback)\" dir=in action=allow program=\"" + trayExe + "\" protocol=TCP localip=127.0.0.1 remoteip=127.0.0.1 localport=1082 enable=yes profile=any",
                out c4);

            return c3 == 0 && c4 == 0;
        }

        public static bool ApplyDynamicPortFix()
        {
            int c1, c2;
            RunHiddenCommand("netsh.exe", "int ipv4 set dynamicport tcp start=49152 num=16384", out c1);
            RunHiddenCommand("netsh.exe", "int ipv4 set dynamicport udp start=49152 num=16384", out c2);
            return c1 == 0 && c2 == 0;
        }

        public static bool RunElevatedSelfAction(string flag, out string message)
        {
            message = "";
            try
            {
                string selfExe = Assembly.GetExecutingAssembly().Location;
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = selfExe,
                    Arguments = flag,
                    Verb = "runas",
                    UseShellExecute = true,
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                using (Process p = Process.Start(psi))
                {
                    if (p == null)
                    {
                        message = "未能启动提权辅助进程";
                        return false;
                    }
                    if (!p.WaitForExit(15000))
                    {
                        message = "提权修复超时，请重试";
                        return false;
                    }
                    if (p.ExitCode == 0)
                    {
                        message = "修复成功！";
                        return true;
                    }
                    message = "系统命令返回异常退出码：" + p.ExitCode;
                    return false;
                }
            }
            catch (Win32Exception ex)
            {
                if (ex.NativeErrorCode == 1223)
                {
                    message = "您已取消管理员授权（UAC）";
                    return false;
                }
                message = "提权失败：" + ex.Message;
                return false;
            }
            catch (Exception ex)
            {
                message = "提权修复异常：" + ex.Message;
                return false;
            }
        }

        public static bool InjectClashGlobalScript(string scriptDir, out string message)
        {
            message = "";
            try
            {
                string clashDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "io.github.clash-verge-rev.clash-verge-rev");
                string profilesDir = Path.Combine(clashDir, "profiles");
                if (!Directory.Exists(profilesDir))
                {
                    message = "未找到 Clash Verge profiles 目录，请使用「复制脚本」手动粘贴。";
                    return false;
                }
                string scriptPath = Path.Combine(profilesDir, "Script.js");
                string content = GetClashScriptContent(scriptDir);
                File.WriteAllText(scriptPath, content, new UTF8Encoding(false));

                // 预置学术规则缓存文件到 Clash ruleset 目录，防止首次冷启动时 1082 未就绪导致 Mihomo 加载报错
                try
                {
                    string rulesetDir = Path.Combine(clashDir, "ruleset");
                    Directory.CreateDirectory(rulesetDir);
                    string targetRuleFile = Path.Combine(rulesetDir, SmartL3ResourceManager.AcademicRulesFileName);
                    string localRuleFile = Path.Combine(scriptDir, SmartL3ResourceManager.AcademicRulesFileName);
                    string yamlContent = File.Exists(localRuleFile)
                        ? File.ReadAllText(localRuleFile, Encoding.UTF8)
                        : SmartL3ResourceManager.GetFallbackAcademicRulesYaml();
                    File.WriteAllText(targetRuleFile, yamlContent, new UTF8Encoding(false));
                }
                catch { }

                message = "已成功写入 Clash 全局扩展脚本：\n" + scriptPath + "\n\n请在 Clash Verge 中点击一次订阅卡片以重载生效，并将「南京大学」策略组切换为「南京大学VPN」。";
                return true;
            }
            catch (Exception ex)
            {
                message = "写入 Clash 脚本失败：" + ex.Message;
                return false;
            }
        }
    }

    #endregion

    #region VPN 核心控制器

    internal sealed class VpnController : IDisposable
    {
        private const long MaxLogBytes = 5L * 1024L * 1024L;

        private readonly string _scriptDir;
        private readonly string _exePath;
        private readonly string _configPath;
        private readonly string _logPath;

        private readonly object _procLock = new object();
        private readonly object _logLock = new object();
        private readonly object _trustLock = new object();
        private readonly object _recentLock = new object();

        private Process _process;
        private StreamWriter _logWriter;
        private int _logWriteCounter;
        private readonly Queue<string> _recentLines = new Queue<string>();

        private string _lastSmsNotice = "网关要求短信二次认证，请输入收到的 6 位短信验证码";
        private volatile bool _awaitingSms;
        private bool _deviceTrustChecked;
        private volatile bool _isStopping;
        private volatile bool _isConnected;
        private volatile bool _hadKeepAliveOkThisRun;
        private volatile bool _isPreparingStart;
        private volatile bool _isSwitchingToL3;
        private volatile bool _launchedWithL3Resource;
        private volatile bool _l3UpgradeAttemptedThisRun;
        private int _startGeneration;

        public bool IsL3DualChannel { get { return _launchedWithL3Resource; } }
        public bool IsSwitchingToL3 { get { return _isSwitchingToL3; } }

        private readonly object _authErrLock = new object();
        private volatile bool _authFatalBlocked;
        private bool _authErrorNotifiedThisRun;
        private readonly Queue<DateTime> _rapidKickTimestamps = new Queue<DateTime>();
        private const int RapidKickWindowSeconds = 360;
        private const int RapidKickThresholdCount = 3;
        private const int RapidKickUptimeLimitSeconds = 150;

        private int _consecutiveKeepAliveFailures;
        private int _consecutiveNoNodeFailures;
        private DateTime _lastRestartTriggerTime = DateTime.MinValue;
        private DateTime _lastKeepAliveOkTime = DateTime.MinValue;
        private DateTime _connectedSince = DateTime.MinValue;
        private int _consecutiveStartFailures;

        public string AssignedIp { get; private set; }
        public string BestNodeLatency { get; private set; }
        public string LastAuthError { get; private set; }
        private const int KeepAliveSilenceTimeoutSeconds = 240;
        private const int ClockJumpResumeThresholdSeconds = 15;
        private volatile bool _hasKeepAliveUrl;
        private volatile bool _isSystemSuspended;
        private DateTime _lastResumeTime = DateTime.MinValue;
        private DateTime _lastWatchTickTime = DateTime.MinValue;
        private int _resumeProbeInFlight;
        private string _trustedDeviceIdCache = "";
        private DateTime _lastTrustVerifiedTime = DateTime.MinValue;

        public string LastAuthErrorTitle { get; private set; }
        public string LastAuthErrorSummary { get; private set; }
        public bool AuthFatalBlocked { get { return _authFatalBlocked; } }
        public string LastSmsNotice { get { return _lastSmsNotice; } }
        public bool AwaitingSms { get { return _awaitingSms; } }
        public DateTime LastKeepAliveOkTime { get { return _lastKeepAliveOkTime; } }
        public DateTime ConnectedSince { get { return _connectedSince; } }
        public int ConsecutiveStartFailures { get { return _consecutiveStartFailures; } }

        public event Action<string> SmsRequested;
        public event Action<string> LogLineReceived;
        public event Action<string, string, string> AuthFatalError;

        public VpnController(string scriptDir, string exePath, string configPath, string logPath)
        {
            _scriptDir = scriptDir;
            _exePath = exePath;
            _configPath = configPath;
            _logPath = logPath;
            AssignedIp = "";
            BestNodeLatency = "";
            LastAuthError = "";
            LastAuthErrorTitle = "";
            LastAuthErrorSummary = "";
        }

        public void ClearAuthError()
        {
            lock (_authErrLock)
            {
                _authFatalBlocked = false;
                _authErrorNotifiedThisRun = false;
                LastAuthError = "";
                LastAuthErrorTitle = "";
                LastAuthErrorSummary = "";
            }
        }

        public void ResetKickHistory()
        {
            lock (_authErrLock)
            {
                _rapidKickTimestamps.Clear();
            }
        }

        public bool IsRunning
        {
            get
            {
                if (_isPreparingStart || _isSwitchingToL3) return true;
                lock (_procLock)
                {
                    try { return _process != null && !_process.HasExited; }
                    catch { return false; }
                }
            }
        }

        public bool IsConnected { get { return _isSwitchingToL3 || (IsRunning && _isConnected); } }

        public void ResetBackoff()
        {
            _consecutiveStartFailures = 0;
        }

        public string[] GetRecentLogs()
        {
            lock (_recentLock)
            {
                return _recentLines.ToArray();
            }
        }

        private void PushRecentLog(string line)
        {
            if (string.IsNullOrWhiteSpace(line)) return;
            lock (_recentLock)
            {
                _recentLines.Enqueue(line);
                while (_recentLines.Count > 40) _recentLines.Dequeue();
            }
            Action<string> handler = LogLineReceived;
            if (handler != null)
            {
                try { handler(line); } catch { }
            }
        }

        private static void ClearProxyEnvironment(ProcessStartInfo psi)
        {
            string[] keys = new string[]
            {
                "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY",
                "http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy"
            };
            foreach (string key in keys)
            {
                try
                {
                    if (psi.EnvironmentVariables.ContainsKey(key))
                    {
                        psi.EnvironmentVariables.Remove(key);
                    }
                }
                catch { }
            }
        }

        private void EnsureLogWriterLocked()
        {
            if (_logWriter != null) return;
            try
            {
                FileStream fs = new FileStream(_logPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                _logWriter = new StreamWriter(fs, new UTF8Encoding(false)) { AutoFlush = true };
            }
            catch { }
        }

        private void CloseLogWriterLocked()
        {
            if (_logWriter != null)
            {
                try { _logWriter.Flush(); } catch { }
                try { _logWriter.Dispose(); } catch { }
                _logWriter = null;
            }
        }

        private void RotateLogIfNeededLocked()
        {
            try
            {
                FileInfo fi = new FileInfo(_logPath);
                if (fi.Exists && fi.Length >= MaxLogBytes)
                {
                    CloseLogWriterLocked();
                    string oldPath = _logPath + ".old";
                    try { if (File.Exists(oldPath)) File.Delete(oldPath); } catch { }
                    File.Move(_logPath, oldPath);
                    EnsureLogWriterLocked();
                    if (_logWriter != null)
                    {
                        _logWriter.WriteLine("[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] [LogRotate] 日志文件超过 5MB，已自动归档至 " + Path.GetFileName(oldPath));
                    }
                }
            }
            catch { }
        }

        public void Log(string text)
        {
            string formatted = "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] " + text;
            WriteRawLog(formatted);
            PushRecentLog(formatted);
        }

        private void WriteRawLog(string line)
        {
            lock (_logLock)
            {
                try
                {
                    _logWriteCounter++;
                    if (_logWriteCounter >= 200)
                    {
                        _logWriteCounter = 0;
                        RotateLogIfNeededLocked();
                    }
                    EnsureLogWriterLocked();
                    if (_logWriter != null) _logWriter.WriteLine(line);
                }
                catch
                {
                    CloseLogWriterLocked();
                }
            }
        }

        public void Start()
        {
            Stop();

            if (!File.Exists(_exePath))
            {
                Log("[VpnController] 未找到核心程序: " + _exePath);
                return;
            }

            lock (_logLock)
            {
                _logWriteCounter = 0;
                RotateLogIfNeededLocked();
            }

            lock (_trustLock) { _deviceTrustChecked = false; }
            ClearAuthError();

            _isStopping = false;
            _isConnected = false;
            _awaitingSms = false;
            _hadKeepAliveOkThisRun = false;
            _isPreparingStart = true;
            _isSwitchingToL3 = false;
            _launchedWithL3Resource = false;
            _l3UpgradeAttemptedThisRun = false;
            int myGen = Interlocked.Increment(ref _startGeneration);
            _hasKeepAliveUrl = DetectKeepAliveConfigured(_configPath);
            _isSystemSuspended = false;
            _lastWatchTickTime = DateTime.MinValue;
            _consecutiveKeepAliveFailures = 0;
            _consecutiveNoNodeFailures = 0;
            _connectedSince = DateTime.MinValue;
            _lastKeepAliveOkTime = DateTime.MinValue;
            AssignedIp = "";
            BestNodeLatency = "";

            Thread starter = new Thread(() =>
            {
                try
                {
                    string sid = "";
                    string devId = "";
                    string resFile = "";
                    SmartL3PrepStatus prepStatus;
                    SmartL3ResourceManager.TryPrepareSmartL3(_scriptDir, _configPath, Log, out sid, out devId, out resFile, out prepStatus);
                    if (_isStopping || myGen != _startGeneration) return;

                    // 明确检测到网关网络超时/不可达时，不再白起核心干等 25s，直接递增退避交由 Watchdog 等待网络恢复
                    if (prepStatus == SmartL3PrepStatus.NetworkUnreachable)
                    {
                        Interlocked.Increment(ref _consecutiveStartFailures);
                        return;
                    }

                    bool prepared = prepStatus == SmartL3PrepStatus.Ready;
                    lock (_procLock)
                    {
                        if (_isStopping || myGen != _startGeneration) return;
                        SpawnZjuConnectLocked(prepared ? sid : "", prepared ? devId : "", prepared ? resFile : "");
                    }
                }
                catch (Exception ex)
                {
                    Log("[VpnController] 启动核心异常: " + ex.Message);
                }
                finally
                {
                    _isPreparingStart = false;
                }
            });
            starter.IsBackground = true;
            starter.Start();
        }

        private void SpawnZjuConnectLocked(string sid, string deviceId, string resourceFilePath)
        {
            bool useSmartL3 = !string.IsNullOrEmpty(sid) && !string.IsNullOrEmpty(deviceId) && !string.IsNullOrEmpty(resourceFilePath) && File.Exists(resourceFilePath);
            string args = "--config \"" + _configPath + "\"";
            if (useSmartL3)
            {
                args += " --sid \"" + sid + "\" --device-id \"" + deviceId + "\" --resource-file \"" + resourceFilePath + "\"";
                _launchedWithL3Resource = true;
                Log("[SmartL3] 正在以「校内 L3 + 学术库 TCP」智能双通道模式启动核心...");
            }
            else
            {
                _launchedWithL3Resource = false;
            }

            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = _exePath,
                Arguments = args,
                WorkingDirectory = _scriptDir,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            ClearProxyEnvironment(psi);

            Process proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            proc.OutputDataReceived += (s, e) => { if (ReferenceEquals(proc, _process)) HandleOutput(e.Data); };
            proc.ErrorDataReceived += (s, e) => { if (ReferenceEquals(proc, _process)) HandleOutput(e.Data); };
            proc.Exited += (s, e) =>
            {
                bool switching = _isSwitchingToL3 || !ReferenceEquals(proc, _process);
                if (!switching)
                {
                    _isConnected = false;
                    _awaitingSms = false;
                }
                if (!_isStopping && !switching)
                {
                    if (!_hadKeepAliveOkThisRun) Interlocked.Increment(ref _consecutiveStartFailures);
                    try { Log("[VpnController] zju-connect 进程已退出 (ExitCode=" + proc.ExitCode + ")"); } catch { }
                }
            };

            _process = proc;
            _process.Start();
            _process.BeginOutputReadLine();
            _process.BeginErrorReadLine();
        }

        private void HotSwitchToSmartL3Async(int expectedGen)
        {
            Thread t = new Thread(() =>
            {
                try
                {
                    // 略等 250ms 确保 zju-connect 已完成 client_data.json 落盘写入
                    Thread.Sleep(250);
                    if (_isStopping || expectedGen != _startGeneration) return;

                    string sid, devId, resFile;
                    if (!SmartL3ResourceManager.TryPrepareSmartL3(_scriptDir, _configPath, Log, out sid, out devId, out resFile))
                    {
                        AutoTrustDeviceAsync();
                        return;
                    }
                    if (_isStopping || expectedGen != _startGeneration) return;

                    _isSwitchingToL3 = true;
                    Log("[SmartL3] 新登录凭据已就绪，正在 1 秒内无感升级至「校内 L3 + 数据库 TCP」双通道...");
                    try
                    {
                        lock (_procLock)
                        {
                            if (_isStopping || expectedGen != _startGeneration) return;
                            KillManagedAndOrphanLocked();
                            _consecutiveKeepAliveFailures = 0;
                            _consecutiveNoNodeFailures = 0;
                            SpawnZjuConnectLocked(sid, devId, resFile);
                        }
                    }
                    finally
                    {
                        _isSwitchingToL3 = false;
                    }
                }
                catch (Exception ex)
                {
                    _isSwitchingToL3 = false;
                    Log("[SmartL3] 无感切换异常，保持常规隧道运行: " + ex.Message);
                    AutoTrustDeviceAsync();
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        public void TriggerZombieRestart(string reason)
        {
            lock (_procLock)
            {
                if ((DateTime.Now - _lastRestartTriggerTime).TotalSeconds < 15) return;
                _lastRestartTriggerTime = DateTime.Now;
                _consecutiveKeepAliveFailures = 0;
                _consecutiveNoNodeFailures = 0;
                _isConnected = false;
                _awaitingSms = false;

                Log("[AutoHeal] 监测到隧道假死/认证失效 [" + reason + "]，正在终止僵尸进程以触发自动静默自愈...");
                KillManagedAndOrphanLocked();
            }
        }

        private static bool DetectKeepAliveConfigured(string configPath)
        {
            try
            {
                if (!File.Exists(configPath)) return false;
                string content = File.ReadAllText(configPath, Encoding.UTF8);
                return Regex.IsMatch(content, @"(?m)^\s*keep_alive_url\s*=\s*""[^""]+""");
            }
            catch
            {
                return false;
            }
        }

        public void NotifySystemSuspend()
        {
            _isSystemSuspended = true;
        }

        public void NotifySystemResume()
        {
            NotifySystemResume(DateTime.Now);
        }

        public void NotifySystemResume(DateTime now)
        {
            _isSystemSuspended = false;
            _lastResumeTime = now;
            _lastWatchTickTime = now;
        }

        /// <summary>
        /// 检测 zju-connect 隧道协程静默僵死（既无 KeepAlive: OK 也不输出报错）
        /// 超过 240 秒无新心跳响应时自动触发无感自愈；支持未配置 keep_alive_url 豁免、休眠挂起暂停与时钟跳跃自动防抢跑保护
        /// </summary>
        public bool CheckKeepAliveSilence()
        {
            return CheckKeepAliveSilence(DateTime.Now, true);
        }

        public bool CheckKeepAliveSilence(DateTime now, bool triggerResumeProbeOnJump)
        {
            if (_isStopping || !IsConnected || _awaitingSms || _isSystemSuspended) return false;
            if (!_hadKeepAliveOkThisRun && !_hasKeepAliveUrl) return false;

            // 检测时钟跳跃（例如系统刚从休眠唤醒，WM_TIMER 比 PowerModes.Resume 早 1~2s 触发，或系统校时）
            if (_lastWatchTickTime != DateTime.MinValue)
            {
                double tickGap = (now - _lastWatchTickTime).TotalSeconds;
                if (tickGap >= ClockJumpResumeThresholdSeconds || tickGap < -5)
                {
                    NotifySystemResume(now);
                    if (triggerResumeProbeOnJump && IsRunning)
                    {
                        ProbeAfterResumeAsync();
                    }
                    return false;
                }
            }
            _lastWatchTickTime = now;

            if (_lastResumeTime != DateTime.MinValue && (now - _lastResumeTime).TotalSeconds < 20)
            {
                return false;
            }

            DateTime refTime = _lastKeepAliveOkTime != DateTime.MinValue ? _lastKeepAliveOkTime : _connectedSince;
            if (refTime == DateTime.MinValue) return false;

            double silentSec = (now - refTime).TotalSeconds;
            if (silentSec >= KeepAliveSilenceTimeoutSeconds)
            {
                TriggerZombieRestart("心跳静默超时（已连续 " + (int)silentSec + "s 无 KeepAlive: OK 响应，疑似隧道协程僵死）");
                return true;
            }
            return false;
        }

        public void ProbeAfterResumeAsync()
        {
            NotifySystemResume();
            if (Interlocked.CompareExchange(ref _resumeProbeInFlight, 1, 0) != 0) return;

            Thread t = new Thread(() =>
            {
                try
                {
                    Log("[Power] 检测到系统唤醒，等待网络就绪后执行快速探活...");
                    Thread.Sleep(3500);
                    if (_isStopping || !IsRunning) return;

                    int socksPort, httpPort;
                    EnvDoctor.GetConfiguredPorts(_scriptDir, out socksPort, out httpPort);
                    int elapsedMs;
                    string detail;
                    bool ok = EnvDoctor.TestEndToEndTunnel(socksPort, out elapsedMs, out detail);

                    if (ok)
                    {
                        _lastKeepAliveOkTime = DateTime.Now;
                        _lastWatchTickTime = DateTime.Now;
                        Log("[Power] 系统唤醒探活通过：VPN 隧道保持活跃 (" + elapsedMs + " ms)。");
                    }
                    else if (!_isStopping && IsRunning)
                    {
                        TriggerZombieRestart("系统休眠唤醒后隧道探活失败");
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _resumeProbeInFlight, 0);
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        private static bool IsTransientNetworkError(string line)
        {
            if (string.IsNullOrEmpty(line)) return false;
            string[] netMarkers = new string[]
            {
                "i/o timeout", "timed out", "timeout", "deadline exceeded",
                "dial tcp", "no such host", "connection refused", "connection reset",
                "network is unreachable", "wsarecv", "wsasend", "eof", "tls:",
                "bad gateway", "service unavailable", "502", "503", "504"
            };
            for (int i = 0; i < netMarkers.Length; i++)
            {
                if (line.IndexOf(netMarkers[i], StringComparison.OrdinalIgnoreCase) >= 0) return true;
            }
            return false;
        }

        private static bool IsFatalAuthError(string line)
        {
            if (string.IsNullOrEmpty(line)) return false;

            // tcp tunnel authentication failed 属于已有会话 SID 过期，应允许静默重建而非熔断
            if (line.IndexOf("tcp tunnel authentication failed", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return false;
            }

            if (line.IndexOf("password authentication failed", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("username or password is incorrect", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("user has been locked", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("account is locked", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("has been locked", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("code 75500000", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("用户名或密码", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("密码错误", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("账号已锁定", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("invalid username", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("invalid password", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("user does not exist", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("验证码错误", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("验证码无效", StringComparison.OrdinalIgnoreCase) >= 0 ||
                (line.IndexOf("bind:", StringComparison.OrdinalIgnoreCase) >= 0 &&
                 (line.IndexOf("forbidden by its access permissions", StringComparison.OrdinalIgnoreCase) >= 0 ||
                  line.IndexOf("Only one usage of each socket address", StringComparison.OrdinalIgnoreCase) >= 0 ||
                  line.IndexOf("address already in use", StringComparison.OrdinalIgnoreCase) >= 0)) ||
                (line.IndexOf("SMS", StringComparison.OrdinalIgnoreCase) >= 0 &&
                 (line.IndexOf("failed", StringComparison.OrdinalIgnoreCase) >= 0 ||
                  line.IndexOf("incorrect", StringComparison.OrdinalIgnoreCase) >= 0 ||
                  line.IndexOf("invalid", StringComparison.OrdinalIgnoreCase) >= 0)))
            {
                return true;
            }

            if (line.IndexOf("Login error:", StringComparison.OrdinalIgnoreCase) >= 0 && !IsTransientNetworkError(line))
            {
                return true;
            }

            return false;
        }

        private static string FormatFriendlyAuthError(string line, out string badgeTitle, out string shortSummary)
        {
            Match lockMatch = Regex.Match(line, @"try again in\s+(\d+)\s+minute", RegexOptions.IgnoreCase);
            if (lockMatch.Success || line.IndexOf("has been locked", StringComparison.OrdinalIgnoreCase) >= 0 || line.IndexOf("锁定", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                string mins = lockMatch.Success ? lockMatch.Groups[1].Value : "若干";
                badgeTitle = "账号已锁定";
                shortSummary = "约 " + mins + " 分钟后解锁（已熔断）";
                return "南大统一身份认证网关提示当前账号已被临时锁定（约 " + mins + " 分钟后自动解锁）。\n\n" +
                       "为避免继续撞击网关导致锁定延长，程序已立即停止自动重连。\n" +
                       "请点击密码栏右侧「显示」核对并修正密码，待解锁后再手动点击「立即连接 VPN」。\n\n原始返回：\n" + line;
            }

            Match attMatch = Regex.Match(line, @"(\d+)\s+attempts?\s+left", RegexOptions.IgnoreCase);
            if (attMatch.Success)
            {
                string left = attMatch.Groups[1].Value;
                badgeTitle = "账号或密码错误";
                shortSummary = "仅剩 " + left + " 次机会（已熔断）";
                return "南大学工号或统一身份认证密码不正确（网关提示还剩 " + left + " 次尝试机会）。\n\n" +
                       "为防止触发网关 60 分钟锁号，程序已立即停止自动重试！\n" +
                       "请点击密码框右侧「显示」仔细核对密码无误后，再手动点击「立即连接 VPN」。\n\n原始返回：\n" + line;
            }

            if (line.IndexOf("password", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("用户名或密码", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("75500000", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                badgeTitle = "账号或密码错误";
                shortSummary = "请核对密码后重连（已熔断）";
                return "南大学工号或密码校验未通过，程序已立即停止自动重试以防账号锁定。\n\n" +
                       "请点击密码框右侧「显示」核对凭据后再手动点击「立即连接 VPN」。\n\n原始返回：\n" + line;
            }

            if (line.IndexOf("bind:", StringComparison.OrdinalIgnoreCase) >= 0 &&
                (line.IndexOf("forbidden by its access permissions", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 line.IndexOf("Only one usage of each socket address", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 line.IndexOf("address already in use", StringComparison.OrdinalIgnoreCase) >= 0))
            {
                badgeTitle = "本地端口冲突";
                shortSummary = "1080/1081 被占用或被系统保留";
                return "本地代理端口（1080 或 1081）绑定失败，程序已停止自动重试。\n\n" +
                       "常见原因：端口被其他软件占用，或被 Windows Hyper-V/WSL 动态保留端口段封死。\n" +
                       "请点击主界面右上角「环境体检」查看具体占用进程，或一键重置系统动态端口范围。\n\n原始返回：\n" + line;
            }

            if (line.IndexOf("SMS", StringComparison.OrdinalIgnoreCase) >= 0 || line.IndexOf("验证码", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                badgeTitle = "短信验证失败";
                shortSummary = "验证码无效或过期（已熔断）";
                return "短信验证码校验失败或已过期，程序已暂停自动重试。\n请重新点击「立即连接 VPN」获取最新验证码。\n\n原始返回：\n" + line;
            }

            badgeTitle = "登录认证失败";
            shortSummary = "已停止重试，请核对账号";
            return "aTrust 网关拒绝了本次登录请求，程序已停止自动重试以保护账号安全。\n\n原始返回：\n" + line;
        }

        private void HandleSessionInvalidated(string line)
        {
            bool triggerKickGuard = false;
            int kickCount = 0;

            double uptimeSec = _connectedSince != DateTime.MinValue
                ? (DateTime.Now - _connectedSince).TotalSeconds
                : 0.0;

            if (uptimeSec > 0 && uptimeSec < RapidKickUptimeLimitSeconds)
            {
                lock (_authErrLock)
                {
                    DateTime now = DateTime.Now;
                    // 与上次记录间隔至少 12 秒，避免同一轮多行 invalid SID 报错重复计数
                    DateTime lastKick = DateTime.MinValue;
                    foreach (DateTime dt in _rapidKickTimestamps) lastKick = dt;
                    if (lastKick == DateTime.MinValue || (now - lastKick).TotalSeconds >= 12)
                    {
                        _rapidKickTimestamps.Enqueue(now);
                    }
                    while (_rapidKickTimestamps.Count > 0 && (now - _rapidKickTimestamps.Peek()).TotalSeconds > RapidKickWindowSeconds)
                    {
                        _rapidKickTimestamps.Dequeue();
                    }
                    kickCount = _rapidKickTimestamps.Count;
                    if (kickCount >= RapidKickThresholdCount && !_authErrorNotifiedThisRun)
                    {
                        _authFatalBlocked = true;
                        _authErrorNotifiedThisRun = true;
                        LastAuthError = line;
                        LastAuthErrorTitle = "多端并发互踢";
                        LastAuthErrorSummary = "其他设备正在顶号（已避让暂停）";
                        triggerKickGuard = true;
                    }
                }
            }

            if (triggerKickGuard)
            {
                Log("[KickGuard] 监测到 6 分钟内连续 " + kickCount + " 次短命会话被踢下线 (invalid SID)，判定同一学号正在另一台电脑频繁登录抢占！");
                Action<string, string, string> errHandler = AuthFatalError;
                if (errHandler != null)
                {
                    string detailMsg =
                        "检测到您的南大学号正在另一台设备（如宿舍台式机 / 另一台笔记本）同时运行并反复自动重连，导致两端每隔约 1 分钟互相将对方踢下线（invalid SID）！\n\n" +
                        "为彻底结束「乒乓互踢」，本机已自动暂停重连并将连接权让出。\n" +
                        "建议仅在当前正在使用的电脑保持连接；若需本机恢复连接，请先断开另一台设备的 VPN，再点击「立即连接 VPN」。";
                    try { errHandler("多端并发互踢", "其他设备正在顶号（已避让暂停）", detailMsg); } catch { }
                }
                return;
            }

            TriggerZombieRestart("服务端会话已注销/租期到期 (invalid SID/Session Expired)");
        }

        private void HandleOutput(string line)
        {
            if (line == null) return;
            WriteRawLog(line);

            // 仅将关键状态日志推送至 UI 迷你日志栏（过滤高频普通连接行）
            if (line.IndexOf("-> VPN", StringComparison.OrdinalIgnoreCase) < 0 &&
                line.IndexOf("-> DIRECT", StringComparison.OrdinalIgnoreCase) < 0 &&
                line.IndexOf("Register func", StringComparison.OrdinalIgnoreCase) < 0)
            {
                PushRecentLog(line);
            }

            // 抓取分配内网 IP
            Match ipMatch = Regex.Match(line, @"Received IP:\s*([0-9\.]+)");
            if (ipMatch.Success) AssignedIp = ipMatch.Groups[1].Value;

            // 抓取最佳节点延迟
            Match msMatch = Regex.Match(line, @"quality score\s+(\d+\s*ms)", RegexOptions.IgnoreCase);
            if (msMatch.Success) BestNodeLatency = msMatch.Groups[1].Value;

            // 致命认证错误熔断（防止密码错误被看门狗反复自动重试导致账号锁定）
            if (IsFatalAuthError(line))
            {
                bool shouldNotify = false;
                string badgeTitle = "";
                string shortSummary = "";
                string detailMsg = "";

                lock (_authErrLock)
                {
                    _authFatalBlocked = true;
                    LastAuthError = line;
                    if (!_authErrorNotifiedThisRun)
                    {
                        _authErrorNotifiedThisRun = true;
                        shouldNotify = true;
                        detailMsg = FormatFriendlyAuthError(line, out badgeTitle, out shortSummary);
                        LastAuthErrorTitle = badgeTitle;
                        LastAuthErrorSummary = shortSummary;
                    }
                }

                if (shouldNotify)
                {
                    Log("[AuthGuard] 监测到认证失败 [" + badgeTitle + "]，已立即熔断自动重连以保护账号不被锁定！");
                    Action<string, string, string> errHandler = AuthFatalError;
                    if (errHandler != null)
                    {
                        try { errHandler(badgeTitle, shortSummary, detailMsg); } catch { }
                    }
                }
            }

            // 短信发送提示抓取
            if (line.IndexOf("验证码已发送", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("SMS message sent", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("valid:", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                Match m = Regex.Match(line, @"(验证码[^\r\n]+)");
                if (m.Success) _lastSmsNotice = m.Groups[1].Value;
            }

            // 触发短信验证码输入
            if (line.IndexOf("Please enter the SMS verification code", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("SMS verification code", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                _awaitingSms = true;
                try { SystemSounds.Asterisk.Play(); } catch { }
                Action<string> smsHandler = SmsRequested;
                if (smsHandler != null)
                {
                    try { smsHandler(_lastSmsNotice); } catch { }
                }
            }

            // 隧道建立
            if (line.IndexOf("VPN client started", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("SOCKS5 server listening", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                _isConnected = true;
                _awaitingSms = false;
                LastAuthError = "";
                if (_connectedSince == DateTime.MinValue) _connectedSince = DateTime.Now;
            }

            // 心跳结果
            if (line.IndexOf("KeepAlive: OK", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                _isConnected = true;
                _awaitingSms = false;
                _hadKeepAliveOkThisRun = true;
                _consecutiveKeepAliveFailures = 0;
                _consecutiveNoNodeFailures = 0;
                _consecutiveStartFailures = 0;
                _lastKeepAliveOkTime = DateTime.Now;
                if (_connectedSince == DateTime.MinValue) _connectedSince = DateTime.Now;
            }
            else if (line.IndexOf("KeepAlive:", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                _consecutiveKeepAliveFailures++;
                if (_consecutiveKeepAliveFailures >= 3)
                {
                    TriggerZombieRestart("心跳连续 " + _consecutiveKeepAliveFailures + " 次失败 (KeepAlive Failed/EOF)");
                }
            }

            // 会话失效瞬时断言 + 跨端并发互踢检测 (KickGuard)
            if (line.IndexOf("invalid SID", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("tcp tunnel authentication failed", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("ticket not found", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("session expired", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                HandleSessionInvalidated(line);
            }

            // 节点耗尽监测
            if (line.IndexOf("no available aTrust node", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                _consecutiveNoNodeFailures++;
                if (_consecutiveNoNodeFailures >= 5)
                {
                    TriggerZombieRestart("连续 5 次无可用 aTrust 接入节点 (No Available Nodes)");
                }
            }

            // 登录后处理：若当前为常规认证模式启动，自动复用新会话无感升级为 L3 双通道；若已处于 L3 双通道则执行设备授信
            if (line.IndexOf("VPN client started", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                if (!_launchedWithL3Resource && !_l3UpgradeAttemptedThisRun && !_isStopping)
                {
                    _l3UpgradeAttemptedThisRun = true;
                    HotSwitchToSmartL3Async(_startGeneration);
                }
                else
                {
                    AutoTrustDeviceAsync();
                }
            }
            else if (line.IndexOf("Client data saved to", StringComparison.OrdinalIgnoreCase) >= 0 && _launchedWithL3Resource)
            {
                AutoTrustDeviceAsync();
            }
        }

        public bool SubmitSmsCode(string rawCode, bool trustDevice)
        {
            if (string.IsNullOrWhiteSpace(rawCode)) return false;
            string code = rawCode.Trim();
            if (trustDevice && !code.StartsWith("$")) code = "$" + code;

            lock (_procLock)
            {
                try
                {
                    if (_process != null && !_process.HasExited)
                    {
                        _process.StandardInput.WriteLine(code);
                        _process.StandardInput.Flush();
                        _awaitingSms = false;
                        lock (_trustLock) { _deviceTrustChecked = false; }
                        Log("[SMS] 已提交短信验证码" + (trustDevice ? "（已附带 $ 受信任设备前缀）" : "") + "，等待网关校验...");
                        return true;
                    }
                }
                catch (Exception ex)
                {
                    Log("[SMS] 提交验证码失败: " + ex.Message);
                }
            }
            return false;
        }

        public bool ShouldSkipAutoTrust(string currentDeviceId, DateTime now)
        {
            if (string.IsNullOrEmpty(currentDeviceId)) return false;
            return string.Equals(_trustedDeviceIdCache, currentDeviceId, StringComparison.OrdinalIgnoreCase) &&
                   _lastTrustVerifiedTime != DateTime.MinValue &&
                   (now - _lastTrustVerifiedTime).TotalHours < 12;
        }

        public void AutoTrustDeviceAsync()
        {
            string devId = "";
            try { devId = ConfigHelper.Load(_configPath).DeviceId; } catch { }

            lock (_trustLock)
            {
                if (_deviceTrustChecked) return;
                if (ShouldSkipAutoTrust(devId, DateTime.Now))
                {
                    _deviceTrustChecked = true;
                    return;
                }
                _deviceTrustChecked = true;
            }

            Thread t = new Thread(() =>
            {
                try
                {
                    Thread.Sleep(2000);
                    RunTrustDevice();
                }
                catch (Exception ex)
                {
                    Log("[AutoTrust] 自动执行设备授信异常: " + ex.Message);
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        public string RunTrustDevice()
        {
            try
            {
                Log("[AutoTrust] 正在向 aTrust 网关校验并登记受信任设备 (trust-device)...");
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = _exePath,
                    Arguments = "--config \"" + _configPath + "\" -trust-device",
                    WorkingDirectory = _scriptDir,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    StandardErrorEncoding = Encoding.UTF8
                };
                ClearProxyEnvironment(psi);

                using (Process p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadToEnd();
                    string err = p.StandardError.ReadToEnd();
                    p.WaitForExit(10000);

                    string result = (output + "\n" + err).Trim();
                    string devId = "";
                    try { devId = ConfigHelper.Load(_configPath).DeviceId; } catch { }

                    if (result.IndexOf("Device already trusted", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        lock (_trustLock)
                        {
                            _trustedDeviceIdCache = devId;
                            _lastTrustVerifiedTime = DateTime.Now;
                        }
                        Log("[AutoTrust] 校验通过：当前设备已登记在服务端受信任终端列表中，无需重复登记。");
                    }
                    else if (result.IndexOf("Device trusted successfully", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        lock (_trustLock)
                        {
                            _trustedDeviceIdCache = devId;
                            _lastTrustVerifiedTime = DateTime.Now;
                        }
                        Log("[AutoTrust] 登记成功：已成功将当前设备登记为服务端受信任终端（已生效免二次认证）！");
                    }
                    else
                    {
                        Log("[AutoTrust] 授信接口返回: " + result);
                    }
                    return result;
                }
            }
            catch (Exception ex)
            {
                string errMsg = "[AutoTrust] 授信执行失败: " + ex.Message;
                Log(errMsg);
                return errMsg;
            }
        }

        private void KillManagedAndOrphanLocked()
        {
            try
            {
                if (_process != null)
                {
                    try
                    {
                        if (!_process.HasExited)
                        {
                            _process.Kill();
                            _process.WaitForExit(1000);
                        }
                    }
                    catch { }
                    try { _process.Dispose(); } catch { }
                    _process = null;
                }
            }
            catch { }

            try
            {
                foreach (Process p in Process.GetProcessesByName("zju-connect"))
                {
                    try { p.Kill(); p.WaitForExit(500); } catch { }
                    finally { try { p.Dispose(); } catch { } }
                }
            }
            catch { }
        }

        public void Stop()
        {
            _isStopping = true;
            _isPreparingStart = false;
            _isSwitchingToL3 = false;
            Interlocked.Increment(ref _startGeneration);
            _isConnected = false;
            _awaitingSms = false;
            lock (_procLock) { KillManagedAndOrphanLocked(); }
        }

        public void Dispose()
        {
            Stop();
            lock (_logLock) { CloseLogWriterLocked(); }
        }
    }

    #endregion

    #region 现代自绘 UI 控件（圆角卡片、圆角按钮、聚焦边框输入框）

    internal sealed class RoundedCardPanel : Panel
    {
        public int CornerRadius { get; set; }
        public Color CardBackColor { get; set; }
        public Color BorderColor { get; set; }
        public float BorderThickness { get; set; }

        public RoundedCardPanel()
        {
            CornerRadius = 12;
            CardBackColor = Color.White;
            BorderColor = Color.FromArgb(228, 232, 240);
            BorderThickness = 1f;
            BackColor = Color.Transparent;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.UserPaint | ControlStyles.SupportsTransparentBackColor, true);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle rect = new Rectangle(0, 0, Width - 1, Height - 1);
            using (GraphicsPath path = Win32Native.CreateRoundedRectPath(rect, CornerRadius))
            using (SolidBrush br = new SolidBrush(CardBackColor))
            using (Pen pen = new Pen(BorderColor, BorderThickness))
            {
                e.Graphics.FillPath(br, path);
                if (BorderThickness > 0) e.Graphics.DrawPath(pen, path);
            }
        }
    }

    internal sealed class ModernButton : Control
    {
        private bool _hover;
        private bool _pressed;

        public int CornerRadius { get; set; }
        public Color NormalColor { get; set; }
        public Color HoverColor { get; set; }
        public Color PressedColor { get; set; }
        public Color BorderColor { get; set; }
        public bool IsOutlined { get; set; }

        public ModernButton()
        {
            CornerRadius = 10;
            NormalColor = Color.FromArgb(106, 27, 154);
            HoverColor = Color.FromArgb(123, 44, 191);
            PressedColor = Color.FromArgb(86, 20, 128);
            BorderColor = Color.FromArgb(215, 220, 230);
            ForeColor = Color.White;
            Font = new Font("Microsoft YaHei UI", 10f, FontStyle.Bold);
            Cursor = Cursors.Hand;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.UserPaint | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
        }

        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; _pressed = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e) { if (e.Button == MouseButtons.Left) { _pressed = true; Invalidate(); } base.OnMouseDown(e); }
        protected override void OnMouseUp(MouseEventArgs e) { _pressed = false; Invalidate(); base.OnMouseUp(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            Rectangle rect = new Rectangle(0, 0, Width - 1, Height - 1);

            Color fill = !Enabled ? Color.FromArgb(215, 218, 226)
                       : _pressed ? PressedColor
                       : _hover ? HoverColor
                       : NormalColor;

            Color textCol = !Enabled ? Color.FromArgb(145, 152, 165) : ForeColor;

            using (GraphicsPath path = Win32Native.CreateRoundedRectPath(rect, CornerRadius))
            using (SolidBrush br = new SolidBrush(fill))
            {
                e.Graphics.FillPath(br, path);
                if (IsOutlined)
                {
                    using (Pen pen = new Pen(_hover ? Color.FromArgb(123, 44, 191) : BorderColor, 1f))
                    {
                        e.Graphics.DrawPath(pen, path);
                    }
                }
            }

            TextRenderer.DrawText(
                e.Graphics,
                Text,
                Font,
                rect,
                textCol,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine
            );
        }
    }

    internal sealed class ModernInputBox : Panel
    {
        private readonly TextBox _inner;
        private readonly Label _btnEye;
        private bool _focused;
        private bool _isPassword;
        private bool _passwordVisible;

        public Color BorderNormal { get; set; }
        public Color BorderFocused { get; set; }
        public Color InnerBackColor { get; set; }

        public TextBox InnerTextBox { get { return _inner; } }
        public string Value
        {
            get { return _inner.Text; }
            set { _inner.Text = value ?? ""; }
        }

        public ModernInputBox(bool isPassword, bool centerLarge)
        {
            _isPassword = isPassword;
            BorderNormal = Color.FromArgb(218, 223, 232);
            BorderFocused = Color.FromArgb(123, 44, 191);
            InnerBackColor = Color.FromArgb(250, 251, 253);
            BackColor = Color.Transparent;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.UserPaint | ControlStyles.SupportsTransparentBackColor, true);

            _inner = new TextBox
            {
                BorderStyle = BorderStyle.None,
                BackColor = InnerBackColor,
                ForeColor = Color.FromArgb(31, 41, 55),
                Font = centerLarge
                    ? new Font("Consolas", 15f, FontStyle.Bold)
                    : new Font("Microsoft YaHei UI", 10f, FontStyle.Regular),
                TextAlign = centerLarge ? HorizontalAlignment.Center : HorizontalAlignment.Left,
                UseSystemPasswordChar = isPassword
            };

            _inner.GotFocus += (s, e) => { _focused = true; _inner.BackColor = Color.White; Invalidate(); };
            _inner.LostFocus += (s, e) => { _focused = false; _inner.BackColor = InnerBackColor; Invalidate(); };
            Controls.Add(_inner);

            if (isPassword)
            {
                _btnEye = new Label
                {
                    Text = "显示",
                    AutoSize = false,
                    Width = 42,
                    TextAlign = ContentAlignment.MiddleCenter,
                    Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Regular),
                    ForeColor = Color.FromArgb(123, 44, 191),
                    BackColor = Color.Transparent,
                    Cursor = Cursors.Hand
                };
                _btnEye.Click += (s, e) =>
                {
                    _passwordVisible = !_passwordVisible;
                    _inner.UseSystemPasswordChar = !_passwordVisible;
                    _btnEye.Text = _passwordVisible ? "隐藏" : "显示";
                };
                Controls.Add(_btnEye);
            }

            Height = centerLarge ? 42 : 38;
            LayoutInner();
        }

        protected override void OnResize(EventArgs eventargs)
        {
            base.OnResize(eventargs);
            LayoutInner();
        }

        private void LayoutInner()
        {
            if (_inner == null) return;
            int rightPad = _btnEye != null ? 48 : 12;
            int top = Math.Max(6, (Height - _inner.PreferredHeight) / 2);
            _inner.SetBounds(12, top, Math.Max(40, Width - 12 - rightPad), _inner.PreferredHeight);
            if (_btnEye != null)
            {
                _btnEye.SetBounds(Width - 46, 2, 42, Height - 4);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle rect = new Rectangle(0, 0, Width - 1, Height - 1);
            Color bg = _focused ? Color.White : InnerBackColor;
            Color bd = _focused ? BorderFocused : BorderNormal;
            float bw = _focused ? 1.6f : 1f;

            using (GraphicsPath path = Win32Native.CreateRoundedRectPath(rect, 9))
            using (SolidBrush br = new SolidBrush(bg))
            using (Pen pen = new Pen(bd, bw))
            {
                e.Graphics.FillPath(br, path);
                e.Graphics.DrawPath(pen, path);
            }
        }
    }

    #endregion

    #region 高颜值 GUI 启动与控制面板窗口

    internal sealed class MainDashboardForm : Form
    {
        private readonly TrayAppContext _app;
        private readonly string _scriptDir;
        private readonly string _configPath;

        // 顶部状态元素
        private Panel _headerPanel;
        private RoundedCardPanel _statusPill;
        private Label _lblStatusDot;
        private Label _lblStatusText;
        private Label _lblMetaInfo;

        // 账号认证卡片
        private ModernInputBox _inputUser;
        private ModernInputBox _inputPass;
        private CheckBox _chkRemember;
        private CheckBox _chkAutoStart;

        // 短信验证卡片
        private RoundedCardPanel _smsCard;
        private Label _lblSmsTitle;
        private Label _lblSmsHint;
        private ModernInputBox _inputSms;
        private ModernButton _btnSubmitSms;
        private CheckBox _chkTrustSms;

        // 主操作按钮与迷你日志
        private ModernButton _btnPrimary;
        private ModernButton _btnReconnect;
        private ModernButton _btnTrust;
        private ModernButton _btnLog;
        private Label _lblMiniLog;
        private ModernButton _btnEnvDoctor;
        private ModernButton _btnWebVpn;

        private bool _lastSmsHighlight;
        private bool _hasEnvAlert;

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ClassStyle |= 0x00020000; // CS_DROPSHADOW 柔和窗口阴影
                return cp;
            }
        }

        public MainDashboardForm(TrayAppContext app, string scriptDir, string configPath)
        {
            _app = app;
            _scriptDir = scriptDir;
            _configPath = configPath;

            Text = "南京大学校园网 VPN (NJU-Connect)";
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(440, 626);
            BackColor = Color.FromArgb(245, 246, 250);
            DoubleBuffered = true;
            Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Regular);

            try
            {
                string icoPath = Path.Combine(scriptDir, "nju.ico");
                if (File.Exists(icoPath)) Icon = new Icon(icoPath);
            }
            catch { }

            BuildUi();
            LoadConfigToUi();
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            Win32Native.TryEnableWin11RoundedCorners(Handle);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            // 绘制极细外边框增强窗口精致感
            using (Pen p = new Pen(Color.FromArgb(215, 219, 232), 1f))
            {
                e.Graphics.DrawRectangle(p, 0, 0, ClientSize.Width - 1, ClientSize.Height - 1);
            }
        }

        private void BuildUi()
        {
            int pad = 20;
            int cardW = ClientSize.Width - pad * 2;

            // ==================== 1. 顶部南大紫渐变品牌区 ====================
            _headerPanel = new Panel
            {
                Left = 0,
                Top = 0,
                Width = ClientSize.Width,
                Height = 132
            };
            _headerPanel.Paint += OnHeaderPaint;
            _headerPanel.MouseDown += OnDragWindowMouseDown;
            Controls.Add(_headerPanel);

            // 右上角极简窗口控制按钮（最小化到托盘 / 隐藏）
            Label btnMin = CreateHeaderButton("—", ClientSize.Width - 76, 10, "最小化到任务栏托盘");
            btnMin.Click += (s, e) => HideToTray();
            _headerPanel.Controls.Add(btnMin);

            Label btnClose = CreateHeaderButton("✕", ClientSize.Width - 40, 10, "隐藏到托盘后台运行");
            btnClose.Click += (s, e) => HideToTray();
            _headerPanel.Controls.Add(btnClose);

            // 品牌标题
            Label lblTitle = new Label
            {
                Text = "南京大学校园网 VPN",
                Left = 74,
                Top = 20,
                Width = 270,
                Height = 28,
                Font = new Font("Microsoft YaHei UI", 13.5f, FontStyle.Bold),
                ForeColor = Color.White,
                BackColor = Color.Transparent
            };
            lblTitle.MouseDown += OnDragWindowMouseDown;
            _headerPanel.Controls.Add(lblTitle);

            Label lblSub = new Label
            {
                Text = "NJU-Connect v2.4.1 · 智能 L3 + 学术库双通道",
                Left = 75,
                Top = 50,
                Width = 192,
                Height = 20,
                Font = new Font("Microsoft YaHei UI", 8.2f, FontStyle.Regular),
                ForeColor = Color.FromArgb(230, 214, 248),
                BackColor = Color.Transparent
            };
            lblSub.MouseDown += OnDragWindowMouseDown;
            _headerPanel.Controls.Add(lblSub);

            // 品牌区右缘快捷胶囊按钮：WebVPN 免踢直达 + 环境体检
            _btnWebVpn = new ModernButton
            {
                Text = "WebVPN",
                Left = ClientSize.Width - 172,
                Top = 46,
                Width = 70,
                Height = 24,
                CornerRadius = 12,
                NormalColor = Color.FromArgb(124, 58, 237),
                HoverColor = Color.FromArgb(147, 51, 234),
                PressedColor = Color.FromArgb(91, 33, 182),
                ForeColor = Color.White,
                Font = new Font("Microsoft YaHei UI", 7.8f, FontStyle.Bold)
            };
            _btnWebVpn.Click += (s, e) => _app.OpenWebVpnPortalAsync();
            ToolTip webVpnTip = new ToolTip();
            webVpnTip.SetToolTip(_btnWebVpn, "复用当前会话免踢打开南大 WebVPN 门户（零踢出、零改规则）");
            _headerPanel.Controls.Add(_btnWebVpn);

            // 品牌区右缘精致「环境体检」快捷胶囊按钮
            _btnEnvDoctor = new ModernButton
            {
                Text = "环境体检",
                Left = ClientSize.Width - 96,
                Top = 46,
                Width = 76,
                Height = 24,
                CornerRadius = 12,
                NormalColor = Color.FromArgb(147, 51, 234),
                HoverColor = Color.FromArgb(168, 85, 247),
                PressedColor = Color.FromArgb(107, 33, 168),
                ForeColor = Color.White,
                Font = new Font("Microsoft YaHei UI", 8.0f, FontStyle.Bold)
            };
            _btnEnvDoctor.Click += (s, e) => _app.OpenEnvDoctor();
            _headerPanel.Controls.Add(_btnEnvDoctor);

            // 顶部悬浮状态胶囊条
            _statusPill = new RoundedCardPanel
            {
                Left = pad,
                Top = 82,
                Width = cardW,
                Height = 36,
                CornerRadius = 10,
                CardBackColor = Color.FromArgb(255, 255, 255),
                BorderColor = Color.FromArgb(230, 224, 242),
                BorderThickness = 1f
            };
            _headerPanel.Controls.Add(_statusPill);

            _lblStatusDot = new Label
            {
                Text = "●",
                Left = 12,
                Top = 8,
                Width = 18,
                Height = 20,
                Font = new Font("Segoe UI", 10f, FontStyle.Bold),
                ForeColor = Color.FromArgb(148, 163, 184),
                BackColor = Color.Transparent
            };
            _statusPill.Controls.Add(_lblStatusDot);

            _lblStatusText = new Label
            {
                Text = "未连接",
                Left = 30,
                Top = 8,
                Width = 136,
                Height = 20,
                Font = new Font("Microsoft YaHei UI", 9.3f, FontStyle.Bold),
                ForeColor = Color.FromArgb(51, 65, 85),
                BackColor = Color.Transparent
            };
            _statusPill.Controls.Add(_lblStatusText);

            _lblMetaInfo = new Label
            {
                Text = "SOCKS5 :1080 | HTTP :1081",
                Left = 166,
                Top = 8,
                Width = cardW - 178,
                Height = 20,
                AutoEllipsis = true,
                TextAlign = ContentAlignment.MiddleRight,
                Font = new Font("Microsoft YaHei UI", 8.2f, FontStyle.Regular),
                ForeColor = Color.FromArgb(100, 116, 139),
                BackColor = Color.Transparent
            };
            _statusPill.Controls.Add(_lblMetaInfo);

            // ==================== 2. 统一身份认证卡片 ====================
            RoundedCardPanel authCard = new RoundedCardPanel
            {
                Left = pad,
                Top = 148,
                Width = cardW,
                Height = 204
            };
            Controls.Add(authCard);

            Label lblAuthTitle = new Label
            {
                Text = "统一身份认证账号",
                Left = 18,
                Top = 14,
                Width = 200,
                Height = 22,
                Font = new Font("Microsoft YaHei UI", 10f, FontStyle.Bold),
                ForeColor = Color.FromArgb(30, 41, 59),
                BackColor = Color.Transparent
            };
            authCard.Controls.Add(lblAuthTitle);

            Label lblGatewayBadge = new Label
            {
                Text = "vpn.nju.edu.cn",
                Left = cardW - 140,
                Top = 16,
                Width = 122,
                Height = 18,
                TextAlign = ContentAlignment.MiddleRight,
                Font = new Font("Consolas", 8.5f, FontStyle.Regular),
                ForeColor = Color.FromArgb(123, 44, 191),
                BackColor = Color.Transparent
            };
            authCard.Controls.Add(lblGatewayBadge);

            Label lblUser = new Label
            {
                Text = "学工号",
                Left = 18,
                Top = 44,
                Width = 100,
                Height = 18,
                Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Regular),
                ForeColor = Color.FromArgb(100, 116, 139),
                BackColor = Color.Transparent
            };
            authCard.Controls.Add(lblUser);

            _inputUser = new ModernInputBox(false, false)
            {
                Left = 18,
                Top = 64,
                Width = cardW - 36
            };
            authCard.Controls.Add(_inputUser);

            Label lblPass = new Label
            {
                Text = "密码",
                Left = 18,
                Top = 108,
                Width = 100,
                Height = 18,
                Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Regular),
                ForeColor = Color.FromArgb(100, 116, 139),
                BackColor = Color.Transparent
            };
            authCard.Controls.Add(lblPass);

            _inputPass = new ModernInputBox(true, false)
            {
                Left = 18,
                Top = 128,
                Width = cardW - 36
            };
            _inputPass.InnerTextBox.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Enter)
                {
                    e.SuppressKeyPress = true;
                    HandlePrimaryAction();
                }
            };
            authCard.Controls.Add(_inputPass);

            _chkRemember = new CheckBox
            {
                Text = "记住账号密码 (config.toml)",
                Left = 18,
                Top = 172,
                Width = 215,
                Height = 22,
                Checked = true,
                Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Regular),
                ForeColor = Color.FromArgb(71, 85, 105),
                BackColor = Color.Transparent
            };
            authCard.Controls.Add(_chkRemember);

            _chkAutoStart = new CheckBox
            {
                Text = "开机静默自启",
                Left = cardW - 130,
                Top = 172,
                Width = 115,
                Height = 22,
                Checked = _app.IsAutoStartEnabled(),
                Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Regular),
                ForeColor = Color.FromArgb(71, 85, 105),
                BackColor = Color.Transparent
            };
            _chkAutoStart.Click += (s, e) => _app.SetAutoStart(_chkAutoStart.Checked);
            authCard.Controls.Add(_chkAutoStart);

            // ==================== 3. 内嵌短信二次验证卡片 ====================
            _smsCard = new RoundedCardPanel
            {
                Left = pad,
                Top = 364,
                Width = cardW,
                Height = 128
            };
            Controls.Add(_smsCard);

            _lblSmsTitle = new Label
            {
                Text = "短信二次认证",
                Left = 18,
                Top = 12,
                Width = 180,
                Height = 20,
                Font = new Font("Microsoft YaHei UI", 9.8f, FontStyle.Bold),
                ForeColor = Color.FromArgb(30, 41, 59),
                BackColor = Color.Transparent
            };
            _smsCard.Controls.Add(_lblSmsTitle);

            _lblSmsHint = new Label
            {
                Text = "设备已授信时通常自动免短信；若触发验证将自动弹窗聚焦此处",
                Left = 18,
                Top = 34,
                Width = cardW - 36,
                Height = 18,
                Font = new Font("Microsoft YaHei UI", 8.2f, FontStyle.Regular),
                ForeColor = Color.FromArgb(100, 116, 139),
                BackColor = Color.Transparent
            };
            _smsCard.Controls.Add(_lblSmsHint);

            _inputSms = new ModernInputBox(false, true)
            {
                Left = 18,
                Top = 56,
                Width = cardW - 146,
                Height = 40
            };
            _inputSms.InnerTextBox.MaxLength = 10;
            _inputSms.InnerTextBox.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Enter)
                {
                    e.SuppressKeyPress = true;
                    SubmitSmsFromUi();
                }
            };
            _smsCard.Controls.Add(_inputSms);

            _btnSubmitSms = new ModernButton
            {
                Text = "提交验证",
                Left = cardW - 118,
                Top = 56,
                Width = 100,
                Height = 40,
                CornerRadius = 9,
                IsOutlined = true,
                NormalColor = Color.FromArgb(248, 250, 252),
                HoverColor = Color.FromArgb(243, 236, 252),
                PressedColor = Color.FromArgb(233, 218, 250),
                ForeColor = Color.FromArgb(100, 116, 139),
                Font = new Font("Microsoft YaHei UI", 9.3f, FontStyle.Bold)
            };
            _btnSubmitSms.Click += (s, e) => SubmitSmsFromUi();
            _smsCard.Controls.Add(_btnSubmitSms);

            _chkTrustSms = new CheckBox
            {
                Text = "提交时登记为受信任设备（自动附加 $ 前缀，后续免短信）",
                Left = 18,
                Top = 101,
                Width = cardW - 36,
                Height = 20,
                Checked = true,
                Font = new Font("Microsoft YaHei UI", 8.2f, FontStyle.Regular),
                ForeColor = Color.FromArgb(71, 85, 105),
                BackColor = Color.Transparent
            };
            _smsCard.Controls.Add(_chkTrustSms);

            // ==================== 4. 底部操作按钮组 ====================
            _btnPrimary = new ModernButton
            {
                Text = "立即连接 VPN",
                Left = pad,
                Top = 504,
                Width = 176,
                Height = 42,
                CornerRadius = 10,
                Font = new Font("Microsoft YaHei UI", 10.5f, FontStyle.Bold)
            };
            _btnPrimary.Click += (s, e) => HandlePrimaryAction();
            Controls.Add(_btnPrimary);

            _btnReconnect = CreateSecondaryButton("重连", pad + 186, 504, 66);
            _btnReconnect.Click += (s, e) =>
            {
                if (!SaveFormCredentialsIfChecked()) return;
                _app.ReconnectManual();
            };
            Controls.Add(_btnReconnect);

            _btnTrust = CreateSecondaryButton("设备授信", pad + 260, 504, 78);
            _btnTrust.Click += (s, e) => _app.CheckTrustDeviceAsync();
            Controls.Add(_btnTrust);

            _btnLog = CreateSecondaryButton("日志", pad + 346, 504, cardW - 346);
            _btnLog.Click += (s, e) => _app.OpenLogFile();
            Controls.Add(_btnLog);

            // ==================== 5. 底部深色迷你实时动态栏 ====================
            RoundedCardPanel logPanel = new RoundedCardPanel
            {
                Left = pad,
                Top = 558,
                Width = cardW,
                Height = 52,
                CornerRadius = 9,
                CardBackColor = Color.FromArgb(30, 32, 46),
                BorderColor = Color.FromArgb(49, 50, 68),
                BorderThickness = 1f
            };
            Controls.Add(logPanel);

            _lblMiniLog = new Label
            {
                Text = "就绪：等待连接指令...",
                Left = 12,
                Top = 9,
                Width = cardW - 24,
                Height = 34,
                Font = new Font("Consolas", 8.2f, FontStyle.Regular),
                ForeColor = Color.FromArgb(166, 227, 161),
                BackColor = Color.Transparent
            };
            logPanel.Controls.Add(_lblMiniLog);

            // 首屏打开时不自动蓝底全选学工号输入框，保持界面清爽
            Shown += (s, e) =>
            {
                if (!string.IsNullOrEmpty(_inputUser.Value) && !string.IsNullOrEmpty(_inputPass.Value))
                {
                    _inputUser.InnerTextBox.SelectionLength = 0;
                    _btnPrimary.Focus();
                }
            };
        }

        private Label CreateHeaderButton(string glyph, int left, int top, string tooltip)
        {
            Label lbl = new Label
            {
                Text = glyph,
                Left = left,
                Top = top,
                Width = 30,
                Height = 26,
                TextAlign = ContentAlignment.MiddleCenter,
                Font = new Font("Segoe UI", 10f, FontStyle.Bold),
                ForeColor = Color.FromArgb(235, 225, 250),
                BackColor = Color.Transparent,
                Cursor = Cursors.Hand
            };
            lbl.MouseEnter += (s, e) => lbl.BackColor = Color.FromArgb(45, 255, 255, 255);
            lbl.MouseLeave += (s, e) => lbl.BackColor = Color.Transparent;
            ToolTip tip = new ToolTip();
            tip.SetToolTip(lbl, tooltip);
            return lbl;
        }

        private ModernButton CreateSecondaryButton(string text, int left, int top, int width)
        {
            return new ModernButton
            {
                Text = text,
                Left = left,
                Top = top,
                Width = width,
                Height = 42,
                CornerRadius = 10,
                IsOutlined = true,
                NormalColor = Color.White,
                HoverColor = Color.FromArgb(245, 240, 255),
                PressedColor = Color.FromArgb(235, 226, 252),
                ForeColor = Color.FromArgb(51, 65, 85),
                Font = new Font("Microsoft YaHei UI", 9.2f, FontStyle.Regular)
            };
        }

        private void OnHeaderPaint(object sender, PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle rect = new Rectangle(0, 0, _headerPanel.Width, _headerPanel.Height);
            using (LinearGradientBrush grad = new LinearGradientBrush(
                rect,
                Color.FromArgb(88, 28, 135),   // 深邃南大紫
                Color.FromArgb(126, 34, 206),  // 现代亮紫
                LinearGradientMode.ForwardDiagonal))
            {
                e.Graphics.FillRectangle(grad, rect);
            }

            // 装饰性柔和光晕圆弧
            using (SolidBrush glow = new SolidBrush(Color.FromArgb(24, 255, 255, 255)))
            {
                e.Graphics.FillEllipse(glow, _headerPanel.Width - 130, -45, 170, 170);
                e.Graphics.FillEllipse(glow, -40, 50, 120, 120);
            }

            // 左侧白色圆环底托 + 校徽绘制
            Rectangle badgeRect = new Rectangle(20, 20, 44, 44);
            using (SolidBrush whiteBg = new SolidBrush(Color.FromArgb(245, 255, 255, 255)))
            {
                e.Graphics.FillEllipse(whiteBg, badgeRect);
            }
            if (Icon != null)
            {
                try
                {
                    e.Graphics.DrawIcon(Icon, new Rectangle(26, 26, 32, 32));
                }
                catch { }
            }
        }

        private void OnDragWindowMouseDown(object sender, MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left)
            {
                Win32Native.ReleaseCapture();
                Win32Native.SendMessage(Handle, Win32Native.WM_NCLBUTTONDOWN, Win32Native.HT_CAPTION, 0);
            }
        }

        public void LoadConfigToUi()
        {
            VpnConfigData cfg = ConfigHelper.Load(_configPath);
            _inputUser.Value = cfg.Username;
            _inputPass.Value = cfg.Password;
            _chkAutoStart.Checked = _app.IsAutoStartEnabled();
        }

        private bool SaveFormCredentialsIfChecked()
        {
            string user = _inputUser.Value.Trim();
            string pass = _inputPass.Value;
            if (string.IsNullOrEmpty(user) || string.IsNullOrEmpty(pass))
            {
                MessageBox.Show(this, "请先填写完整的南大统一身份认证学工号与密码。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                if (string.IsNullOrEmpty(user)) _inputUser.InnerTextBox.Focus();
                else _inputPass.InnerTextBox.Focus();
                return false;
            }
            if (_chkRemember.Checked)
            {
                try
                {
                    ConfigHelper.SaveCredentials(_configPath, _scriptDir, user, pass);
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, "保存配置失败：" + ex.Message, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return false;
                }
            }
            return true;
        }

        private void HandlePrimaryAction()
        {
            if (_app.IsDownloadingCore)
            {
                return;
            }
            if (_app.IsVpnConnectedOrRunning())
            {
                _app.StopVpnFromUi();
            }
            else
            {
                if (!SaveFormCredentialsIfChecked()) return;
                _app.StartVpnFromUi();
            }
        }

        private void SubmitSmsFromUi()
        {
            string code = _inputSms.Value.Trim();
            if (string.IsNullOrEmpty(code))
            {
                _inputSms.InnerTextBox.Focus();
                return;
            }
            if (_app.SubmitSmsCodeFromUi(code, _chkTrustSms.Checked))
            {
                _inputSms.Value = "";
                _lblSmsHint.Text = "验证码已提交，正在等待网关完成认证...";
                _lblSmsHint.ForeColor = Color.FromArgb(123, 44, 191);
            }
            else
            {
                MessageBox.Show(this, "当前没有等待短信验证的 VPN 连接进程，请先点击「立即连接 VPN」。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        public void FocusSmsPrompt(string noticeText)
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action<string>(FocusSmsPrompt), noticeText);
                return;
            }
            BringToFrontAndShow();
            if (!string.IsNullOrEmpty(noticeText))
            {
                _lblSmsHint.Text = noticeText;
            }
            SetSmsHighlight(true);
            _inputSms.InnerTextBox.Focus();
            _inputSms.InnerTextBox.SelectAll();
        }

        private void SetSmsHighlight(bool highlight)
        {
            if (_lastSmsHighlight == highlight) return;
            _lastSmsHighlight = highlight;

            if (highlight)
            {
                _smsCard.CardBackColor = Color.FromArgb(255, 251, 235);
                _smsCard.BorderColor = Color.FromArgb(245, 158, 11);
                _smsCard.BorderThickness = 1.6f;
                _lblSmsTitle.Text = "● 等待输入短信验证码";
                _lblSmsTitle.ForeColor = Color.FromArgb(180, 83, 9);
                _lblSmsHint.ForeColor = Color.FromArgb(146, 64, 14);
                _btnSubmitSms.IsOutlined = false;
                _btnSubmitSms.NormalColor = Color.FromArgb(234, 88, 12);
                _btnSubmitSms.HoverColor = Color.FromArgb(249, 115, 22);
                _btnSubmitSms.PressedColor = Color.FromArgb(194, 65, 12);
                _btnSubmitSms.ForeColor = Color.White;
            }
            else
            {
                _smsCard.CardBackColor = Color.White;
                _smsCard.BorderColor = Color.FromArgb(228, 232, 240);
                _smsCard.BorderThickness = 1f;
                _lblSmsTitle.Text = "短信二次认证";
                _lblSmsTitle.ForeColor = Color.FromArgb(30, 41, 59);
                _lblSmsHint.Text = "设备已授信时通常自动免短信；若触发验证将自动弹窗聚焦此处";
                _lblSmsHint.ForeColor = Color.FromArgb(100, 116, 139);
                _btnSubmitSms.IsOutlined = true;
                _btnSubmitSms.NormalColor = Color.FromArgb(248, 250, 252);
                _btnSubmitSms.HoverColor = Color.FromArgb(243, 236, 252);
                _btnSubmitSms.PressedColor = Color.FromArgb(233, 218, 250);
                _btnSubmitSms.ForeColor = Color.FromArgb(100, 116, 139);
            }
            _smsCard.Invalidate();
            _btnSubmitSms.Invalidate();
        }

        private static string TruncateVisualWidth(string s, int maxCols)
        {
            if (string.IsNullOrEmpty(s)) return "";
            int cols = 0;
            StringBuilder sb = new StringBuilder();
            foreach (char ch in s)
            {
                int w = ch > 127 ? 2 : 1;
                if (cols + w > maxCols)
                {
                    sb.Append("...");
                    break;
                }
                sb.Append(ch);
                cols += w;
            }
            return sb.ToString();
        }

        public void ShowAuthError(string title, string summary, string detail)
        {
            if (IsDisposed) return;
            if (InvokeRequired)
            {
                BeginInvoke(new Action<string, string, string>(ShowAuthError), title, summary, detail);
                return;
            }
            BringToFrontAndShow();
            _lblStatusDot.ForeColor = Color.FromArgb(220, 38, 38);
            _lblStatusText.Text = string.IsNullOrEmpty(title) ? "认证失败" : title;
            _lblStatusText.ForeColor = Color.FromArgb(185, 28, 28);
            _lblMetaInfo.Text = string.IsNullOrEmpty(summary) ? "已停止自动重试" : summary;
            MessageBox.Show(this, detail, "南京大学 VPN - " + _lblStatusText.Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            _inputPass.InnerTextBox.Focus();
            _inputPass.InnerTextBox.SelectAll();
        }

        public void RefreshDashboardState(bool connected, bool alive, bool awaitingSms, bool clashRunning, string ip, string latency, DateTime lastKeepAlive, string[] recentLogs)
        {
            RefreshDashboardState(connected, alive, awaitingSms, clashRunning, ip, latency, lastKeepAlive, recentLogs, false, "", "", "");
        }

        public void RefreshDashboardState(bool connected, bool alive, bool awaitingSms, bool clashRunning, string ip, string latency, DateTime lastKeepAlive, string[] recentLogs, bool downloadingCore, string downloadStatusText)
        {
            RefreshDashboardState(connected, alive, awaitingSms, clashRunning, ip, latency, lastKeepAlive, recentLogs, downloadingCore, downloadStatusText, "", "");
        }

        public void RefreshDashboardState(bool connected, bool alive, bool awaitingSms, bool clashRunning, string ip, string latency, DateTime lastKeepAlive, string[] recentLogs, bool downloadingCore, string downloadStatusText, string authErrorTitle, string authErrorSummary)
        {
            RefreshDashboardState(connected, alive, awaitingSms, clashRunning, ip, latency, lastKeepAlive, recentLogs, downloadingCore, downloadStatusText, authErrorTitle, authErrorSummary, false);
        }

        public void RefreshDashboardState(bool connected, bool alive, bool awaitingSms, bool clashRunning, string ip, string latency, DateTime lastKeepAlive, string[] recentLogs, bool downloadingCore, string downloadStatusText, string authErrorTitle, string authErrorSummary, bool isL3DualChannel)
        {
            if (IsDisposed) return;

            // 状态胶囊更新
            if (downloadingCore)
            {
                _lblStatusDot.ForeColor = Color.FromArgb(123, 44, 191);
                _lblStatusText.Text = "准备核心引擎";
                _lblStatusText.ForeColor = Color.FromArgb(106, 27, 154);
                _lblMetaInfo.Text = string.IsNullOrEmpty(downloadStatusText) ? "正在自动下载 zju-connect..." : downloadStatusText;
                SetSmsHighlight(false);
            }
            else if (awaitingSms)
            {
                _lblStatusDot.ForeColor = Color.FromArgb(234, 88, 12);
                _lblStatusText.Text = "等待短信验证";
                _lblStatusText.ForeColor = Color.FromArgb(194, 65, 12);
                _lblMetaInfo.Text = "请输入下方 6 位短信验证码";
                SetSmsHighlight(true);
            }
            else if (connected)
            {
                _lblStatusDot.ForeColor = Color.FromArgb(22, 163, 74);
                _lblStatusText.Text = "已连接 · 畅通";
                _lblStatusText.ForeColor = Color.FromArgb(21, 128, 61);
                string modeTag = (isL3DualChannel ? "L3 · " : "") + (clashRunning ? "Clash协同" : "PAC接管");
                string ipTag = string.IsNullOrEmpty(ip) ? ":1080" : ip;
                string kaTag = lastKeepAlive != DateTime.MinValue ? (" · " + lastKeepAlive.ToString("HH:mm:ss")) : "";
                _lblMetaInfo.Text = ipTag + " · " + modeTag + kaTag;
                SetSmsHighlight(false);
            }
            else if (alive)
            {
                _lblStatusDot.ForeColor = Color.FromArgb(123, 44, 191);
                _lblStatusText.Text = "正在建立隧道...";
                _lblStatusText.ForeColor = Color.FromArgb(106, 27, 154);
                _lblMetaInfo.Text = "正在握手认证 vpn.nju.edu.cn";
            }
            else if (!string.IsNullOrEmpty(authErrorTitle))
            {
                _lblStatusDot.ForeColor = Color.FromArgb(220, 38, 38);
                _lblStatusText.Text = authErrorTitle;
                _lblStatusText.ForeColor = Color.FromArgb(185, 28, 28);
                _lblMetaInfo.Text = string.IsNullOrEmpty(authErrorSummary) ? "已熔断自动重试，请核对账号密码" : authErrorSummary;
                SetSmsHighlight(false);
            }
            else
            {
                _lblStatusDot.ForeColor = Color.FromArgb(148, 163, 184);
                _lblStatusText.Text = "未连接";
                _lblStatusText.ForeColor = Color.FromArgb(71, 85, 105);
                _lblMetaInfo.Text = "SOCKS5 :1080 | HTTP :1081";
                SetSmsHighlight(false);
            }

            // 主按钮状态切换
            if (downloadingCore)
            {
                _btnPrimary.Text = "正在准备核心...";
                _btnPrimary.NormalColor = Color.FromArgb(148, 163, 184);
                _btnPrimary.HoverColor = Color.FromArgb(148, 163, 184);
                _btnPrimary.PressedColor = Color.FromArgb(148, 163, 184);
            }
            else if (connected || alive)
            {
                _btnPrimary.Text = connected ? "断开 VPN 连接" : "取消连接";
                _btnPrimary.NormalColor = Color.FromArgb(220, 38, 38);
                _btnPrimary.HoverColor = Color.FromArgb(239, 68, 68);
                _btnPrimary.PressedColor = Color.FromArgb(185, 28, 28);
            }
            else
            {
                _btnPrimary.Text = "立即连接 VPN";
                _btnPrimary.NormalColor = Color.FromArgb(106, 27, 154);
                _btnPrimary.HoverColor = Color.FromArgb(126, 34, 206);
                _btnPrimary.PressedColor = Color.FromArgb(88, 28, 135);
            }
            _btnPrimary.Invalidate();

            // 同步开机自启勾选
            _chkAutoStart.Checked = _app.IsAutoStartEnabled();

            // 刷新底部 2 行精简实时日志（按中英文视觉宽度精确截断，永不折行）
            if (recentLogs != null && recentLogs.Length > 0)
            {
                int start = Math.Max(0, recentLogs.Length - 2);
                StringBuilder sb = new StringBuilder();
                for (int i = start; i < recentLogs.Length; i++)
                {
                    if (sb.Length > 0) sb.AppendLine();
                    sb.Append(TruncateVisualWidth(recentLogs[i], 50));
                }
                _lblMiniLog.Text = sb.ToString();
            }
        }

        public void BringToFrontAndShow()
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action(BringToFrontAndShow));
                return;
            }
            if (!Visible) Show();
            if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
            TopMost = true;
            Activate();
            Win32Native.SetForegroundWindow(Handle);
            TopMost = false;
        }

        public void SetEnvAlertBadge(bool hasError, bool hasWarn)
        {
            if (IsDisposed || _btnEnvDoctor == null) return;
            if (InvokeRequired)
            {
                BeginInvoke(new Action<bool, bool>(SetEnvAlertBadge), hasError, hasWarn);
                return;
            }
            bool alert = hasError || hasWarn;
            if (_hasEnvAlert == alert && !alert) return;
            _hasEnvAlert = alert;

            if (hasError)
            {
                _btnEnvDoctor.Text = "● 体检";
                _btnEnvDoctor.NormalColor = Color.FromArgb(220, 38, 38);
                _btnEnvDoctor.HoverColor = Color.FromArgb(239, 68, 68);
                _btnEnvDoctor.PressedColor = Color.FromArgb(185, 28, 28);
            }
            else if (hasWarn)
            {
                _btnEnvDoctor.Text = "● 体检";
                _btnEnvDoctor.NormalColor = Color.FromArgb(217, 119, 6);
                _btnEnvDoctor.HoverColor = Color.FromArgb(245, 158, 11);
                _btnEnvDoctor.PressedColor = Color.FromArgb(180, 83, 9);
            }
            else
            {
                _btnEnvDoctor.Text = "环境体检";
                _btnEnvDoctor.NormalColor = Color.FromArgb(147, 51, 234);
                _btnEnvDoctor.HoverColor = Color.FromArgb(168, 85, 247);
                _btnEnvDoctor.PressedColor = Color.FromArgb(107, 33, 168);
            }
            _btnEnvDoctor.Invalidate();
        }

        public void HideToTray()
        {
            Hide();
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            // 点击关闭默认隐藏到托盘后台保活，真正退出由托盘菜单触发
            if (e.CloseReason == CloseReason.UserClosing && !_app.IsExiting)
            {
                e.Cancel = true;
                HideToTray();
                return;
            }
            base.OnFormClosing(e);
        }
    }

    /// <summary>
    /// 环境自检与一键修复窗口（与主面板一致的南大紫现代卡片视觉风格）
    /// </summary>
    internal sealed class EnvDoctorForm : Form
    {
        private readonly TrayAppContext _app;
        private readonly string _scriptDir;
        private Panel _headerPanel;
        private Panel _listPanel;
        private Label _lblOverview;
        private Label _lblTunnelStatus;
        private ModernButton _btnRescan;
        private ModernButton _btnTestTunnel;

        public EnvDoctorForm(TrayAppContext app, string scriptDir, Icon appIcon)
        {
            _app = app;
            _scriptDir = scriptDir;

            Text = "环境体检与一键修复 - NJU-Connect";
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(540, 566);
            BackColor = Color.FromArgb(245, 246, 250);
            DoubleBuffered = true;
            Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Regular);
            if (appIcon != null) Icon = appIcon;

            BuildUi();
            Shown += (s, e) => RunScanAsync();
        }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ClassStyle |= 0x00020000;
                return cp;
            }
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            Win32Native.TryEnableWin11RoundedCorners(Handle);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using (Pen p = new Pen(Color.FromArgb(215, 219, 232), 1f))
            {
                e.Graphics.DrawRectangle(p, 0, 0, ClientSize.Width - 1, ClientSize.Height - 1);
            }
        }

        private void BuildUi()
        {
            _headerPanel = new Panel
            {
                Left = 0,
                Top = 0,
                Width = ClientSize.Width,
                Height = 76
            };
            _headerPanel.Paint += (s, e) =>
            {
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                Rectangle rect = new Rectangle(0, 0, _headerPanel.Width, _headerPanel.Height);
                using (LinearGradientBrush grad = new LinearGradientBrush(
                    rect,
                    Color.FromArgb(88, 28, 135),
                    Color.FromArgb(126, 34, 206),
                    LinearGradientMode.ForwardDiagonal))
                {
                    e.Graphics.FillRectangle(grad, rect);
                }
            };
            _headerPanel.MouseDown += OnDragDown;
            Controls.Add(_headerPanel);

            Label lblTitle = new Label
            {
                Text = "运行环境体检与一键修复",
                Left = 20,
                Top = 15,
                Width = 340,
                Height = 26,
                Font = new Font("Microsoft YaHei UI", 12.5f, FontStyle.Bold),
                ForeColor = Color.White,
                BackColor = Color.Transparent
            };
            lblTitle.MouseDown += OnDragDown;
            _headerPanel.Controls.Add(lblTitle);

            _lblOverview = new Label
            {
                Text = "正在检测本机目录权限、端口、防火墙与 Clash 协同环境...",
                Left = 20,
                Top = 44,
                Width = 460,
                Height = 20,
                Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Regular),
                ForeColor = Color.FromArgb(233, 213, 255),
                BackColor = Color.Transparent
            };
            _lblOverview.MouseDown += OnDragDown;
            _headerPanel.Controls.Add(_lblOverview);

            Label btnCloseX = new Label
            {
                Text = "✕",
                Left = ClientSize.Width - 38,
                Top = 10,
                Width = 28,
                Height = 24,
                TextAlign = ContentAlignment.MiddleCenter,
                Font = new Font("Segoe UI", 10f, FontStyle.Bold),
                ForeColor = Color.FromArgb(235, 225, 250),
                BackColor = Color.Transparent,
                Cursor = Cursors.Hand
            };
            btnCloseX.Click += (s, e) => Close();
            _headerPanel.Controls.Add(btnCloseX);

            _listPanel = new Panel
            {
                Left = 18,
                Top = 88,
                Width = ClientSize.Width - 36,
                Height = 392,
                BackColor = Color.Transparent
            };
            Controls.Add(_listPanel);

            _lblTunnelStatus = new Label
            {
                Text = "提示：若检测到防火墙或 Clash 配置项异常，可直接点击对应行右侧的一键处理按钮。",
                Left = 20,
                Top = 486,
                Width = ClientSize.Width - 40,
                Height = 22,
                Font = new Font("Microsoft YaHei UI", 8.3f, FontStyle.Regular),
                ForeColor = Color.FromArgb(100, 116, 139),
                BackColor = Color.Transparent
            };
            Controls.Add(_lblTunnelStatus);

            _btnRescan = new ModernButton
            {
                Text = "重新体检",
                Left = 20,
                Top = 514,
                Width = 110,
                Height = 36,
                CornerRadius = 9,
                Font = new Font("Microsoft YaHei UI", 9.2f, FontStyle.Bold)
            };
            _btnRescan.Click += (s, e) => RunScanAsync();
            Controls.Add(_btnRescan);

            _btnTestTunnel = new ModernButton
            {
                Text = "实测校内连通性",
                Left = 140,
                Top = 514,
                Width = 136,
                Height = 36,
                CornerRadius = 9,
                IsOutlined = true,
                NormalColor = Color.White,
                HoverColor = Color.FromArgb(245, 240, 255),
                PressedColor = Color.FromArgb(235, 226, 252),
                ForeColor = Color.FromArgb(88, 28, 135),
                Font = new Font("Microsoft YaHei UI", 9.0f, FontStyle.Bold)
            };
            _btnTestTunnel.Click += (s, e) => RunTunnelTestAsync();
            Controls.Add(_btnTestTunnel);

            ModernButton btnClose = new ModernButton
            {
                Text = "关闭",
                Left = ClientSize.Width - 102,
                Top = 514,
                Width = 82,
                Height = 36,
                CornerRadius = 9,
                IsOutlined = true,
                NormalColor = Color.White,
                HoverColor = Color.FromArgb(241, 245, 249),
                PressedColor = Color.FromArgb(226, 232, 240),
                ForeColor = Color.FromArgb(51, 65, 85),
                Font = new Font("Microsoft YaHei UI", 9.0f, FontStyle.Regular)
            };
            btnClose.Click += (s, e) => Close();
            Controls.Add(btnClose);
        }

        private void OnDragDown(object sender, MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left)
            {
                Win32Native.ReleaseCapture();
                Win32Native.SendMessage(Handle, Win32Native.WM_NCLBUTTONDOWN, Win32Native.HT_CAPTION, 0);
            }
        }

        public void RunScanAsync()
        {
            _btnRescan.Enabled = false;
            _lblOverview.Text = "正在全面扫描运行环境，请稍候...";
            ThreadPool.QueueUserWorkItem(_ =>
            {
                List<EnvCheckItem> items = EnvDoctor.RunAllChecks(_scriptDir, _app.IsVpnConnectedOrRunning());
                try
                {
                    if (!IsDisposed)
                    {
                        BeginInvoke(new Action<List<EnvCheckItem>>(RenderItems), items);
                    }
                }
                catch { }
            });
        }

        private void RenderItems(List<EnvCheckItem> items)
        {
            _btnRescan.Enabled = true;
            _listPanel.SuspendLayout();
            _listPanel.Controls.Clear();

            int errCount = 0;
            int warnCount = 0;
            int y = 0;
            int rowW = _listPanel.Width;

            for (int i = 0; i < items.Count; i++)
            {
                EnvCheckItem item = items[i];
                if (item.Severity == CheckSeverity.Error) errCount++;
                else if (item.Severity == CheckSeverity.Warn) warnCount++;

                Color dotColor = item.Severity == CheckSeverity.Ok
                    ? Color.FromArgb(22, 163, 74)
                    : (item.Severity == CheckSeverity.Warn ? Color.FromArgb(217, 119, 6) : Color.FromArgb(220, 38, 38));

                RoundedCardPanel card = new RoundedCardPanel
                {
                    Left = 0,
                    Top = y,
                    Width = rowW,
                    Height = 58,
                    CornerRadius = 9,
                    CardBackColor = Color.White,
                    BorderColor = item.Severity == CheckSeverity.Error
                        ? Color.FromArgb(252, 165, 165)
                        : (item.Severity == CheckSeverity.Warn ? Color.FromArgb(253, 230, 138) : Color.FromArgb(228, 232, 240)),
                    BorderThickness = item.Severity == CheckSeverity.Ok ? 1f : 1.3f
                };

                Label dot = new Label
                {
                    Text = "●",
                    Left = 12,
                    Top = 11,
                    Width = 18,
                    Height = 18,
                    Font = new Font("Segoe UI", 10f, FontStyle.Bold),
                    ForeColor = dotColor,
                    BackColor = Color.Transparent
                };
                card.Controls.Add(dot);

                bool hasAction = !string.IsNullOrEmpty(item.ActionLabel) && !string.IsNullOrEmpty(item.ActionKey);
                int textW = hasAction ? (rowW - 134) : (rowW - 44);

                Label lblName = new Label
                {
                    Text = item.Title,
                    Left = 32,
                    Top = 9,
                    Width = textW,
                    Height = 19,
                    Font = new Font("Microsoft YaHei UI", 9.3f, FontStyle.Bold),
                    ForeColor = Color.FromArgb(30, 41, 59),
                    BackColor = Color.Transparent
                };
                card.Controls.Add(lblName);

                Label lblDesc = new Label
                {
                    Text = item.Summary,
                    Left = 32,
                    Top = 31,
                    Width = textW,
                    Height = 19,
                    AutoEllipsis = true,
                    Font = new Font("Microsoft YaHei UI", 8.2f, FontStyle.Regular),
                    ForeColor = item.Severity == CheckSeverity.Ok ? Color.FromArgb(100, 116, 139) : dotColor,
                    BackColor = Color.Transparent
                };
                card.Controls.Add(lblDesc);

                if (hasAction)
                {
                    string actionKey = item.ActionKey;
                    ModernButton btnAct = new ModernButton
                    {
                        Text = item.ActionLabel,
                        Left = rowW - 96,
                        Top = 14,
                        Width = 84,
                        Height = 30,
                        CornerRadius = 8,
                        NormalColor = item.Severity == CheckSeverity.Error ? Color.FromArgb(220, 38, 38) : Color.FromArgb(106, 27, 154),
                        HoverColor = item.Severity == CheckSeverity.Error ? Color.FromArgb(239, 68, 68) : Color.FromArgb(126, 34, 206),
                        PressedColor = item.Severity == CheckSeverity.Error ? Color.FromArgb(185, 28, 28) : Color.FromArgb(88, 28, 135),
                        ForeColor = Color.White,
                        Font = new Font("Microsoft YaHei UI", 8.2f, FontStyle.Bold)
                    };
                    btnAct.Click += (s, e) => ExecuteFixAction(actionKey);
                    card.Controls.Add(btnAct);
                }

                _listPanel.Controls.Add(card);
                y += 65;
            }

            _listPanel.ResumeLayout();

            if (errCount == 0 && warnCount == 0)
            {
                _lblOverview.Text = "体检通过：全部 " + items.Count + " 项环境检查均正常，可放心使用！";
            }
            else
            {
                _lblOverview.Text = "体检完成：发现 " + errCount + " 项异常、" + warnCount + " 项建议优化，可点击右侧按钮一键处理。";
            }

            _app.UpdateEnvAlertState(errCount > 0, warnCount > 0);
        }

        private void ExecuteFixAction(string actionKey)
        {
            if (actionKey == "fix_firewall")
            {
                DialogResult dr = MessageBox.Show(
                    this,
                    "将请求管理员授权（UAC），仅添加 127.0.0.1 本机回环端口（1080/1081/1082）的最小权限防火墙放行规则，绝不对外网暴露端口。\n\n是否立即执行？",
                    "一键放行本地回环防火墙",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question);
                if (dr != DialogResult.Yes) return;

                string msg;
                bool ok = EnvDoctor.RunElevatedSelfAction("--fix-firewall", out msg);
                MessageBox.Show(this, ok ? "已成功添加两条仅限 127.0.0.1 的最小权限回环防火墙规则！" : msg, "防火墙修复结果", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                RunScanAsync();
            }
            else if (actionKey == "fix_ports")
            {
                DialogResult dr = MessageBox.Show(
                    this,
                    "将请求管理员授权（UAC），把 Windows 动态端口起始段重置为 IANA 标准 49152-65535（解决 Hyper-V/WSL 封死 1080/1081/1082 的问题，重启电脑后永久生效）。\n\n是否立即执行？",
                    "重置系统动态端口段",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question);
                if (dr != DialogResult.Yes) return;

                string msg;
                bool ok = EnvDoctor.RunElevatedSelfAction("--fix-dynamicport", out msg);
                MessageBox.Show(this, ok ? "已成功重置 Windows 动态端口范围为 49152-65535，重启电脑后即可释放被保留的端口！" : msg, "端口段修复结果", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                RunScanAsync();
            }
            else if (actionKey == "clash_inject")
            {
                DialogResult dr = MessageBox.Show(
                    this,
                    "检测到您的 Clash Verge 全局 Script.js 当前为空白默认模板。\n是否自动写入南京大学 VPN 防回环扩展脚本（包含 PROCESS-NAME,zju-connect.exe,DIRECT 与 南京大学VPN 节点）？",
                    "一键注入 Clash 防回环脚本",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question);
                if (dr != DialogResult.Yes) return;

                string msg;
                bool ok = EnvDoctor.InjectClashGlobalScript(_scriptDir, out msg);
                MessageBox.Show(this, msg, "Clash 脚本注入", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                RunScanAsync();
            }
            else if (actionKey == "clash_copy")
            {
                try
                {
                    Clipboard.SetText(EnvDoctor.GetClashScriptContent(_scriptDir));
                    string clashProfiles = Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "io.github.clash-verge-rev.clash-verge-rev"), "profiles");
                    MessageBox.Show(
                        this,
                        "已将完整的「南京大学 VPN 防回环 Clash 脚本」复制到剪贴板！\n\n因您已有自定义脚本，为防止覆盖您的个性化规则，请打开 Clash Verge Rev → 订阅右键「编辑脚本」将防回环规则合并置顶。",
                        "脚本已复制",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Information);
                    if (Directory.Exists(clashProfiles))
                    {
                        try { Process.Start("explorer.exe", "\"" + clashProfiles + "\""); } catch { }
                    }
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, "复制失败：" + ex.Message, "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
            else if (actionKey == "open_dir")
            {
                try { Process.Start("explorer.exe", "\"" + _scriptDir + "\""); } catch { }
            }
        }

        private void RunTunnelTestAsync()
        {
            _btnTestTunnel.Enabled = false;
            int socksPort, httpPort;
            EnvDoctor.GetConfiguredPorts(_scriptDir, out socksPort, out httpPort);
            _lblTunnelStatus.Text = "正在经由 127.0.0.1:" + socksPort + " 实测穿透 authserver.nju.edu.cn:443 ...";
            _lblTunnelStatus.ForeColor = Color.FromArgb(106, 27, 154);

            ThreadPool.QueueUserWorkItem(_ =>
            {
                int ms;
                string detail;
                bool ok = EnvDoctor.TestEndToEndTunnel(socksPort, out ms, out detail);
                try
                {
                    if (!IsDisposed)
                    {
                        BeginInvoke(new Action(() =>
                        {
                            _btnTestTunnel.Enabled = true;
                            _lblTunnelStatus.Text = (ok ? "✓ 连通正常：" : "✕ 探测失败：") + detail;
                            _lblTunnelStatus.ForeColor = ok ? Color.FromArgb(21, 128, 61) : Color.FromArgb(185, 28, 28);
                        }));
                    }
                }
                catch { }
            });
        }
    }

    #endregion

    #region 系统托盘上下文与跨实例唤醒主循环

    internal sealed class TrayAppContext : ApplicationContext
    {
        private readonly string _scriptDir;
        private readonly string _logPath;
        private readonly string _configPath;
        private readonly string _pacFilePath;
        private readonly string _shortcutPath;
        private readonly string _coreExePath;

        private readonly VpnController _vpn;
        private readonly PacServer _pac;
        private readonly MainDashboardForm _dashboard;
        private EnvDoctorForm _doctorForm;
        private readonly EventWaitHandle _showUiEvent;
        private volatile bool _exiting;
        private volatile bool _isDownloadingCore;
        private volatile string _downloadStatusText = "";
        private readonly object _downloadLock = new object();
        private bool _firewallPromptedThisSession;
        private bool _clashTunWarnedThisSession;

        private readonly Icon _iconConnected;
        private readonly Icon _iconDisconnected;
        private readonly Color _greenColor = Color.FromArgb(40, 167, 69);
        private readonly Color _grayColor = Color.FromArgb(108, 117, 125);

        private readonly NotifyIcon _notifyIcon;
        private readonly ContextMenuStrip _menu;
        private readonly ToolStripMenuItem _itemStatus;
        private readonly ToolStripMenuItem _itemMode;
        private readonly ToolStripMenuItem _itemHealth;
        private readonly ToolStripMenuItem _itemToggle;
        private readonly ToolStripMenuItem _itemAutoStart;
        private readonly System.Windows.Forms.Timer _timer;

        private bool _uiConnected;
        private bool _userDisconnected;
        private bool _clashRunning;
        private bool _clashInitChecked;
        private int _clashOfflineStreak;
        private const int ClashOfflineDebounceCount = 3; // 连续 3 次 (约 18s) 确认 Clash 离线再接管 PAC，防止关机/热重载闪烁改写注册表
        private int _offlineTicks;
        private int _clashCheckTicks = 3;

        public bool IsExiting { get { return _exiting; } }
        public bool IsDownloadingCore { get { return _isDownloadingCore; } }

        public TrayAppContext(string scriptDir, bool silentStart, EventWaitHandle showUiEvent)
        {
            _scriptDir = scriptDir;
            _showUiEvent = showUiEvent;
            _logPath = Path.Combine(scriptDir, "vpn.log");
            _configPath = Path.Combine(scriptDir, "config.toml");
            _pacFilePath = Path.Combine(scriptDir, "nju.pac");
            _coreExePath = Path.Combine(scriptDir, "zju-connect.exe");

            string startupFolder = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            _shortcutPath = Path.Combine(startupFolder, "NJU-Connect-Tray.lnk");

            _iconConnected = LoadOrCreateIcon(Path.Combine(scriptDir, "tray_connected.ico"), _greenColor, "N");
            _iconDisconnected = LoadOrCreateIcon(Path.Combine(scriptDir, "tray_disconnected.ico"), _grayColor, "N");

            _vpn = new VpnController(scriptDir, _coreExePath, _configPath, _logPath);
            SmartL3ResourceManager.EnsureAcademicRulesSyncedFromDisk(scriptDir, msg => _vpn.Log(msg));
            _pac = new PacServer(_pacFilePath, msg => _vpn.Log(msg));

            _dashboard = new MainDashboardForm(this, scriptDir, _configPath);
            _vpn.SmsRequested += notice => _dashboard.FocusSmsPrompt(notice);
            _vpn.AuthFatalError += (title, summary, detail) =>
            {
                // 立即熔断看门狗，杜绝任何自动重试把账号撞锁，并同步将 Clash 切回 DIRECT 避免校内公网站点黑洞
                _userDisconnected = true;
                _offlineTicks = 0;
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    try { _vpn.Stop(); } catch { }
                    try { _pac.SyncSystemProxy(false, _clashRunning); } catch { }
                    try { ClashAutoSync.TrySetNjuGroup(false, msg => _vpn.Log(msg)); } catch { }
                });
                ShowBalloon("南京大学 VPN - " + title, summary, ToolTipIcon.Error);
                _dashboard.ShowAuthError(title, summary, detail);
            };

            // 托盘右键菜单
            _menu = new ContextMenuStrip();

            ToolStripMenuItem itemOpen = new ToolStripMenuItem("打开控制面板") { Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold) };
            itemOpen.Click += (s, e) => _dashboard.BringToFrontAndShow();
            _menu.Items.Add(itemOpen);
            _menu.Items.Add(new ToolStripSeparator());

            _itemStatus = new ToolStripMenuItem("状态: 初始化中...") { Enabled = false };
            _itemMode = new ToolStripMenuItem("分流: 自动感应中...") { Enabled = false };
            _itemHealth = new ToolStripMenuItem("心跳: 等待首次探测...") { Enabled = false };
            _menu.Items.Add(_itemStatus);
            _menu.Items.Add(_itemMode);
            _menu.Items.Add(_itemHealth);
            _menu.Items.Add(new ToolStripSeparator());

            _itemToggle = new ToolStripMenuItem("断开 VPN");
            _itemToggle.Click += (s, e) => ToggleConnection();
            _menu.Items.Add(_itemToggle);

            ToolStripMenuItem itemReconnect = new ToolStripMenuItem("重新连接 VPN");
            itemReconnect.Click += (s, e) => ReconnectManual();
            _menu.Items.Add(itemReconnect);

            ToolStripMenuItem itemSms = new ToolStripMenuItem("输入短信验证码...");
            itemSms.Click += (s, e) => _dashboard.FocusSmsPrompt(_vpn.LastSmsNotice);
            _menu.Items.Add(itemSms);

            ToolStripMenuItem itemTrust = new ToolStripMenuItem("检查/登记受信任设备 (trust-device)");
            itemTrust.Click += (s, e) => CheckTrustDeviceAsync();
            _menu.Items.Add(itemTrust);

            ToolStripMenuItem itemWebVpn = new ToolStripMenuItem("免踢打开 WebVPN 门户 (复用会话)...");
            itemWebVpn.Click += (s, e) => OpenWebVpnPortalAsync();
            _menu.Items.Add(itemWebVpn);

            ToolStripMenuItem itemDoctor = new ToolStripMenuItem("环境体检与一键修复...");
            itemDoctor.Click += (s, e) => OpenEnvDoctor();
            _menu.Items.Add(itemDoctor);

            _menu.Items.Add(new ToolStripSeparator());

            ToolStripMenuItem itemLog = new ToolStripMenuItem("查看运行日志 (vpn.log)");
            itemLog.Click += (s, e) => OpenLogFile();
            _menu.Items.Add(itemLog);

            ToolStripMenuItem itemConfig = new ToolStripMenuItem("编辑账号配置 (config.toml)");
            itemConfig.Click += (s, e) => OpenTextFile(_configPath);
            _menu.Items.Add(itemConfig);

            ToolStripMenuItem itemPac = new ToolStripMenuItem("编辑分流规则 (nju.pac)");
            itemPac.Click += (s, e) => OpenTextFile(_pacFilePath);
            _menu.Items.Add(itemPac);

            ToolStripMenuItem itemDir = new ToolStripMenuItem("打开程序目录");
            itemDir.Click += (s, e) => { try { Process.Start("explorer.exe", "\"" + _scriptDir + "\""); } catch { } };
            _menu.Items.Add(itemDir);

            _menu.Items.Add(new ToolStripSeparator());

            _itemAutoStart = new ToolStripMenuItem("开机静默自启") { Checked = IsAutoStartEnabled() };
            _itemAutoStart.Click += (s, e) => SetAutoStart(!_itemAutoStart.Checked);
            _menu.Items.Add(_itemAutoStart);

            _menu.Items.Add(new ToolStripSeparator());

            ToolStripMenuItem itemExit = new ToolStripMenuItem("彻底退出程序");
            itemExit.Click += (s, e) => ExitApplication();
            _menu.Items.Add(itemExit);

            _notifyIcon = new NotifyIcon
            {
                Icon = _iconDisconnected,
                Text = "南京大学校园网 VPN (初始化中...)",
                ContextMenuStrip = _menu,
                Visible = true
            };
            _notifyIcon.MouseClick += (s, e) =>
            {
                if (e.Button == MouseButtons.Left) _dashboard.BringToFrontAndShow();
            };
            _notifyIcon.DoubleClick += (s, e) => _dashboard.BringToFrontAndShow();

            SystemEvents.PowerModeChanged += OnPowerModeChanged;
            SystemEvents.SessionEnding += OnSessionEnding;

            StartShowUiListener();
            _pac.Start();

            // 如果配置已有真实账号密码（排除示例占位符），自动开始连接；否则停在启动页等待用户输入
            VpnConfigData cfg = ConfigHelper.Load(_configPath);
            bool hasCreds = !string.IsNullOrWhiteSpace(cfg.Username) &&
                            !string.IsNullOrEmpty(cfg.Password) &&
                            cfg.Username.Trim() != "你的南大学工号" &&
                            cfg.Username.Trim() != "your-student-id" &&
                            cfg.Password != "你的统一身份认证密码";
            if (hasCreds)
            {
                StartVpnInternal();
            }
            else
            {
                _userDisconnected = true;
            }

            _timer = new System.Windows.Forms.Timer { Interval = 1500 };
            _timer.Tick += OnTimerTick;
            _timer.Start();

            if (!silentStart || !hasCreds)
            {
                _dashboard.BringToFrontAndShow();
            }
            else
            {
                ShowBalloon("南京大学校园网 VPN", "托盘助手 v2.4.1 已在后台静默启动，正在建立智能双通道...", ToolTipIcon.Info);
            }

            // 启动后台静默环境哨兵（零打扰，仅发现高危隐患时提示并更新角标）
            RunStartupEnvSentinelAsync(silentStart);
        }

        public void UpdateEnvAlertState(bool hasError, bool hasWarn)
        {
            if (_dashboard != null && !_dashboard.IsDisposed)
            {
                _dashboard.SetEnvAlertBadge(hasError, hasWarn);
            }
        }

        public void OpenEnvDoctor()
        {
            if (_dashboard != null && _dashboard.InvokeRequired)
            {
                _dashboard.BeginInvoke(new Action(OpenEnvDoctor));
                return;
            }
            if (_doctorForm == null || _doctorForm.IsDisposed)
            {
                Icon ico = _dashboard != null ? _dashboard.Icon : null;
                _doctorForm = new EnvDoctorForm(this, _scriptDir, ico);
            }
            if (!_doctorForm.Visible) _doctorForm.Show();
            else _doctorForm.RunScanAsync();
            _doctorForm.Activate();
            Win32Native.SetForegroundWindow(_doctorForm.Handle);
        }

        private void RunStartupEnvSentinelAsync(bool silentStart)
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    Thread.Sleep(800);
                    if (_exiting) return;

                    List<EnvCheckItem> items = EnvDoctor.RunAllChecks(_scriptDir, _vpn.IsRunning);
                    bool hasErr = false;
                    bool hasWarn = false;
                    EnvCheckItem dirIssue = null;
                    EnvCheckItem tunDanger = null;

                    for (int i = 0; i < items.Count; i++)
                    {
                        if (items[i].Severity == CheckSeverity.Error) hasErr = true;
                        else if (items[i].Severity == CheckSeverity.Warn) hasWarn = true;

                        if (items[i].Key == "dir_writable" && items[i].Severity == CheckSeverity.Error) dirIssue = items[i];
                        if (items[i].Key == "clash_coexist" && items[i].Severity == CheckSeverity.Error) tunDanger = items[i];
                    }

                    UpdateEnvAlertState(hasErr, hasWarn);

                    if (dirIssue != null && !silentStart && _dashboard != null && !_dashboard.IsDisposed)
                    {
                        _vpn.Log("[EnvDoctor] 启动检查警告：" + dirIssue.Summary);
                        _dashboard.BeginInvoke(new Action(() =>
                        {
                            MessageBox.Show(_dashboard, dirIssue.Summary + "\n\n" + dirIssue.Detail, "运行目录提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        }));
                    }
                    else if (tunDanger != null && !_clashTunWarnedThisSession && _dashboard != null && !_dashboard.IsDisposed)
                    {
                        _clashTunWarnedThisSession = true;
                        _vpn.Log("[EnvDoctor] 高危警告：" + tunDanger.Summary);
                        _dashboard.BeginInvoke(new Action(() =>
                        {
                            DialogResult dr = MessageBox.Show(
                                _dashboard,
                                tunDanger.Summary + "\n\n" + tunDanger.Detail + "\n\n是否立即打开「环境体检」一键处理？",
                                "Clash TUN 防回环高危预警",
                                MessageBoxButtons.YesNo,
                                MessageBoxIcon.Warning);
                            if (dr == DialogResult.Yes) OpenEnvDoctor();
                        }));
                    }
                }
                catch { }
            });
        }

        private void RunPostConnectLoopbackCheckAsync()
        {
            if (_firewallPromptedThisSession) return;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    Thread.Sleep(1800);
                    if (_exiting || !_vpn.IsConnected) return;

                    int socksPort, httpPort;
                    EnvDoctor.GetConfiguredPorts(_scriptDir, out socksPort, out httpPort);
                    int elapsedMs;
                    string detail;
                    bool ok = EnvDoctor.TestEndToEndTunnel(socksPort, out elapsedMs, out detail);
                    if (!ok && !_firewallPromptedThisSession && _vpn.IsConnected)
                    {
                        _firewallPromptedThisSession = true;
                        _vpn.Log("[EnvDoctor] 实测跨进程连接 127.0.0.1:" + socksPort + " 失败（" + detail + "），疑似被 Windows 公用防火墙拦截！");
                        UpdateEnvAlertState(true, false);
                        if (_dashboard != null && !_dashboard.IsDisposed)
                        {
                            _dashboard.BeginInvoke(new Action(() =>
                            {
                                DialogResult dr = MessageBox.Show(
                                    _dashboard,
                                    "VPN 隧道已建立，但实测本机连接 127.0.0.1:" + socksPort + " 代理端口失败！\n\n" +
                                    "这通常是由于 Windows 公用防火墙拦截了本地回环连接。\n" +
                                    "是否立即一键添加最小权限（仅限 127.0.0.1）防火墙放行规则？",
                                    "检测到本地防火墙拦截",
                                    MessageBoxButtons.YesNo,
                                    MessageBoxIcon.Warning);
                                if (dr == DialogResult.Yes)
                                {
                                    string msg;
                                    bool fixedOk = EnvDoctor.RunElevatedSelfAction("--fix-firewall", out msg);
                                    if (fixedOk)
                                    {
                                        int reMs;
                                        string reDetail;
                                        bool retest = EnvDoctor.TestEndToEndTunnel(socksPort, out reMs, out reDetail);
                                        MessageBox.Show(
                                            _dashboard,
                                            retest ? "防火墙放行成功，且 127.0.0.1:" + socksPort + " 实测已恢复畅通 (" + reMs + " ms)！" : "防火墙规则已添加完成，如仍异常请点击「环境体检」排查。",
                                            "防火墙自动修复",
                                            MessageBoxButtons.OK,
                                            MessageBoxIcon.Information);
                                        RunStartupEnvSentinelAsync(true);
                                    }
                                    else
                                    {
                                        MessageBox.Show(_dashboard, msg, "防火墙修复提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                                    }
                                }
                            }));
                        }
                    }
                }
                catch { }
            });
        }

        private void StartShowUiListener()
        {
            if (_showUiEvent == null) return;
            Thread t = new Thread(() =>
            {
                while (!_exiting)
                {
                    try
                    {
                        if (_showUiEvent.WaitOne(500))
                        {
                            if (!_exiting) _dashboard.BringToFrontAndShow();
                        }
                    }
                    catch { break; }
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        private static Icon LoadOrCreateIcon(string icoPath, Color bgColor, string text)
        {
            try { if (File.Exists(icoPath)) return new Icon(icoPath, 32, 32); } catch { }
            using (Bitmap bmp = new Bitmap(32, 32))
            using (Graphics g = Graphics.FromImage(bmp))
            using (SolidBrush bg = new SolidBrush(bgColor))
            using (Pen pen = new Pen(Color.White, 1.5f))
            using (Font font = new Font("Segoe UI", 13f, FontStyle.Bold))
            using (SolidBrush fg = new SolidBrush(Color.White))
            using (StringFormat sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center })
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.FillEllipse(bg, 2, 2, 28, 28);
                g.DrawEllipse(pen, 2, 2, 28, 28);
                g.DrawString(text, font, fg, new RectangleF(0, 0, 32, 32), sf);
                IntPtr hIcon = bmp.GetHicon();
                try { using (Icon tmp = Icon.FromHandle(hIcon)) return (Icon)tmp.Clone(); }
                finally { Win32Native.DestroyIcon(hIcon); }
            }
        }

        public bool IsVpnConnectedOrRunning() { return _vpn.IsConnected || _vpn.IsRunning; }
        public bool IsAutoStartEnabled() { return File.Exists(_shortcutPath); }

        public void SetAutoStart(bool enable)
        {
            try
            {
                if (enable)
                {
                    string selfExe = Assembly.GetExecutingAssembly().Location;
                    string ico = Path.Combine(_scriptDir, "nju.ico") + ",0";
                    // 开机自启默认带 --silent 参数静默常驻托盘
                    Win32Native.CreateShortcut(_shortcutPath, selfExe, "--silent", _scriptDir, ico, "南京大学校园网 VPN 托盘助手 (开机静默自启)");
                }
                else if (File.Exists(_shortcutPath))
                {
                    File.Delete(_shortcutPath);
                }
                _itemAutoStart.Checked = enable;
            }
            catch (Exception ex)
            {
                _vpn.Log("[Tray] 设置开机自启失败: " + ex.Message);
            }
        }

        public void OpenLogFile() { OpenTextFile(_logPath); }

        private void OpenTextFile(string path)
        {
            try
            {
                if (!File.Exists(path)) File.WriteAllText(path, "", Encoding.UTF8);
                Process.Start("notepad.exe", "\"" + path + "\"");
            }
            catch { }
        }

        public void StartVpnFromUi()
        {
            _vpn.ResetBackoff();
            _vpn.ClearAuthError();
            _vpn.ResetKickHistory();
            StartVpnInternal();
        }

        public void StopVpnFromUi()
        {
            StopVpnInternal(true);
        }

        public bool SubmitSmsCodeFromUi(string code, bool trust)
        {
            return _vpn.SubmitSmsCode(code, trust);
        }

        private void ShowBalloon(string title, string text, ToolTipIcon icon)
        {
            try { _notifyIcon.ShowBalloonTip(2500, title, text, icon); } catch { }
        }

        private void StartVpnInternal()
        {
            _userDisconnected = false;
            _offlineTicks = 0;

            if (!File.Exists(_coreExePath))
            {
                EnsureCoreAndStartAsync();
                return;
            }

            if (!_vpn.IsRunning) _vpn.Start();
        }

        private void EnsureCoreAndStartAsync()
        {
            lock (_downloadLock)
            {
                if (_isDownloadingCore) return;
                _isDownloadingCore = true;
                _downloadStatusText = "正在自动拉取核心引擎...";
            }

            ShowBalloon("南京大学校园网 VPN", "首次运行未检测到 zju-connect.exe，正在自动拉取并校验官方核心引擎...", ToolTipIcon.Info);

            Thread t = new Thread(() =>
            {
                string errMsg;
                bool ok = CoreDownloader.EnsureCoreAvailable(
                    _coreExePath,
                    msg => _vpn.Log(msg),
                    (pct, status) => { _downloadStatusText = status; },
                    () => _exiting || _userDisconnected,
                    out errMsg
                );

                lock (_downloadLock)
                {
                    _isDownloadingCore = false;
                    _downloadStatusText = "";
                }

                if (ok && !_exiting && !_userDisconnected)
                {
                    ShowBalloon("核心引擎就绪", "zju-connect " + CoreDownloader.CoreVersion + " 下载并校验通过，正在自动建立 VPN 隧道...", ToolTipIcon.Info);
                    if (!_vpn.IsRunning) _vpn.Start();
                }
                else if (!ok && !_exiting && !_userDisconnected)
                {
                    _userDisconnected = true;
                    _vpn.Log("[Core] 自动拉取核心引擎失败，已暂停自动重试，等待用户重新触发。");
                    try
                    {
                        if (_dashboard != null && !_dashboard.IsDisposed)
                        {
                            _dashboard.BeginInvoke(new Action(() =>
                            {
                                MessageBox.Show(_dashboard, errMsg, "核心引擎下载失败", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                            }));
                        }
                    }
                    catch { }
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        private void StopVpnInternal(bool isManual)
        {
            if (isManual) _userDisconnected = true;
            _offlineTicks = 0;
            _vpn.Stop();
            _pac.SyncSystemProxy(false, _clashRunning);
            if (isManual)
            {
                ClashAutoSync.TrySetNjuGroupAsync(false, msg => _vpn.Log(msg));
            }
            UpdateTrayDisconnected();
        }

        private void ToggleConnection()
        {
            if (_uiConnected || _vpn.IsRunning) StopVpnInternal(true);
            else { _vpn.ResetBackoff(); StartVpnInternal(); }
        }

        public void ReconnectManual()
        {
            _vpn.ResetBackoff();
            _vpn.ClearAuthError();
            _vpn.ResetKickHistory();
            _vpn.Log("[GUI] 用户触发重新连接 VPN...");
            StopVpnInternal(false);
            StartVpnInternal();
        }

        public void OpenWebVpnPortalAsync()
        {
            ShowBalloon("南京大学 WebVPN", "正在复用当前会话无感开启 WebVPN（不会踢出桌面 VPN）...", ToolTipIcon.Info);
            WebVpnLauncher.OpenWebVpnPortalAsync(
                _scriptDir,
                _configPath,
                "https://vpn.nju.edu.cn/portal/",
                msg => _vpn.Log(msg),
                err =>
                {
                    try
                    {
                        if (_dashboard != null && !_dashboard.IsDisposed)
                        {
                            _dashboard.BeginInvoke(new Action(() =>
                            {
                                MessageBox.Show(_dashboard, err, "免踢 WebVPN 启动提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                            }));
                        }
                    }
                    catch { }
                });
        }

        public void CheckTrustDeviceAsync()
        {
            ShowBalloon("南京大学校园网 VPN", "正在向 aTrust 网关校验设备授信状态...", ToolTipIcon.Info);
            ThreadPool.QueueUserWorkItem(_ =>
            {
                string res = _vpn.RunTrustDevice();
                string tip = "设备校验完成，详见运行日志";
                if (res.IndexOf("already trusted", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    tip = "校验通过：当前设备已在受信任终端列表中（免短信生效中）";
                }
                else if (res.IndexOf("trusted successfully", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    tip = "登记成功！已将本机登记为服务端受信任终端";
                }
                ShowBalloon("设备授信结果", tip, ToolTipIcon.Info);
            });
        }

        private void UpdateTrayConnected()
        {
            if (!_uiConnected)
            {
                _uiConnected = true;
                _notifyIcon.Icon = _iconConnected;
                _notifyIcon.Text = "南京大学 VPN (已连接)\n1080(SOCKS5) / 1081(HTTP)";
                _itemStatus.Text = "状态: 已连接 (127.0.0.1:1080)";
                _itemStatus.ForeColor = _greenColor;
                _itemToggle.Text = "断开 VPN";
                ShowBalloon("南京大学校园网 VPN", "已连接成功！\n代理端口: 1080 (SOCKS5) / 1081 (HTTP)", ToolTipIcon.Info);
                RunPostConnectLoopbackCheckAsync();
                ClashAutoSync.TrySetNjuGroupAsync(true, msg => _vpn.Log(msg));
                ClashAutoSync.TryRefreshRuleProviderAsync("nju-academic", msg => _vpn.Log(msg));
            }
        }

        private void UpdateTrayDisconnected()
        {
            if (_uiConnected || _itemStatus.Text.IndexOf("未连接") < 0)
            {
                _uiConnected = false;
                _notifyIcon.Icon = _iconDisconnected;
                _notifyIcon.Text = _userDisconnected ? "南京大学 VPN (已断开)" : "南京大学 VPN (重连中...)";
                _itemStatus.Text = _userDisconnected ? "状态: 未连接 (手动断开)" : "状态: 未连接";
                _itemStatus.ForeColor = _grayColor;
                _itemToggle.Text = "连接 VPN";
            }
        }

        private int GetWatchdogThresholdTicks()
        {
            int fails = _vpn.ConsecutiveStartFailures;
            if (fails <= 0) return 4;   // 6s (1.5s * 4)
            if (fails == 1) return 10;  // 15s
            if (fails == 2) return 20;  // 30s
            return 40;                  // 60s
        }

        private void OnTimerTick(object sender, EventArgs e)
        {
            if (_exiting || Environment.HasShutdownStarted) return;
            try
            {
                bool connected = _vpn.IsConnected;
                bool alive = _vpn.IsRunning;

                if (connected)
                {
                    _offlineTicks = 0;
                    UpdateTrayConnected();
                    _vpn.CheckKeepAliveSilence();
                }
                else
                {
                    UpdateTrayDisconnected();
                    if (_vpn.AuthFatalBlocked)
                    {
                        _userDisconnected = true;
                        _offlineTicks = 0;
                        _itemStatus.Text = "状态: " + (string.IsNullOrEmpty(_vpn.LastAuthErrorTitle) ? "认证失败(已熔断)" : _vpn.LastAuthErrorTitle);
                        _itemStatus.ForeColor = Color.FromArgb(185, 28, 28);
                    }
                    else if (!_userDisconnected && !alive && !_isDownloadingCore)
                    {
                        _offlineTicks++;
                        int threshold = GetWatchdogThresholdTicks();
                        if (_offlineTicks >= threshold)
                        {
                            _offlineTicks = 0;
                            _vpn.Log("[Watchdog] 检测到 VPN 异常离线/未运行（退避 " + (int)(threshold * 1.5) + "s），正在自动拉起自愈...");
                            StartVpnInternal();
                        }
                    }
                    else
                    {
                        _offlineTicks = 0;
                    }
                }

                // 每 6 秒探测一次 Clash(7897) 端口并同步 PAC 注册表状态（内置 18s 离线去抖，防关机/Clash 重载闪烁接管）
                _clashCheckTicks++;
                if (_clashCheckTicks >= 4)
                {
                    _clashCheckTicks = 0;
                    bool prevClashRunning = _clashRunning;
                    bool portNow = Win32Native.TestLocalPortOpen(7897, 80);
                    if (portNow)
                    {
                        _clashOfflineStreak = 0;
                        _clashRunning = true;
                        if (_clashInitChecked && !prevClashRunning && connected)
                        {
                            ClashAutoSync.TrySetNjuGroupAsync(true, msg => _vpn.Log(msg));
                            ClashAutoSync.TryRefreshRuleProviderAsync("nju-academic", msg => _vpn.Log(msg));
                        }
                    }
                    else
                    {
                        _clashOfflineStreak++;
                        if (!_clashInitChecked || _clashOfflineStreak >= ClashOfflineDebounceCount)
                        {
                            _clashRunning = false;
                        }
                    }
                    _clashInitChecked = true;
                    if (!_exiting && !Environment.HasShutdownStarted)
                    {
                        _pac.SyncSystemProxy(connected, _clashRunning);
                    }
                }

                if (_clashRunning) _itemMode.Text = "分流: 智能协同 (Clash 主导)";
                else if (connected) _itemMode.Text = "分流: 独立接管 (PAC 1082 生效)";
                else _itemMode.Text = "分流: 待命中 (VPN 未连接)";

                if (_isDownloadingCore)
                {
                    _itemHealth.Text = "核心: " + (string.IsNullOrEmpty(_downloadStatusText) ? "正在自动下载..." : _downloadStatusText);
                }
                else if (_vpn.AuthFatalBlocked)
                {
                    _itemHealth.Text = "心跳: 已停止 (" + _vpn.LastAuthErrorSummary + ")";
                }
                else if (connected && _vpn.LastKeepAliveOkTime != DateTime.MinValue)
                {
                    _itemHealth.Text = "心跳: 正常 (" + _vpn.LastKeepAliveOkTime.ToString("HH:mm:ss") + ")";
                }
                else if (alive)
                {
                    _itemHealth.Text = _vpn.AwaitingSms ? "心跳: 等待短信验证码" : "心跳: 建立隧道中...";
                }
                else
                {
                    _itemHealth.Text = "心跳: 未运行";
                }

                // 刷新主面板 UI 状态
                _dashboard.RefreshDashboardState(
                    connected,
                    alive,
                    _vpn.AwaitingSms,
                    _clashRunning,
                    _vpn.AssignedIp,
                    _vpn.BestNodeLatency,
                    _vpn.LastKeepAliveOkTime,
                    _vpn.GetRecentLogs(),
                    _isDownloadingCore,
                    _downloadStatusText,
                    _vpn.LastAuthErrorTitle,
                    _vpn.LastAuthErrorSummary,
                    _vpn.IsL3DualChannel
                );
            }
            catch (Exception ex)
            {
                _vpn.Log("[Tray] Timer 异常: " + ex.Message);
            }
        }

        private void OnPowerModeChanged(object sender, PowerModeChangedEventArgs e)
        {
            if (e.Mode == PowerModes.Suspend)
            {
                _vpn.NotifySystemSuspend();
                return;
            }
            if (e.Mode == PowerModes.Resume && !_userDisconnected && !_vpn.AuthFatalBlocked)
            {
                _vpn.NotifySystemResume();
                if (_vpn.IsRunning) _vpn.ProbeAfterResumeAsync();
                else
                {
                    _vpn.ResetBackoff();
                    _vpn.Log("[Power] 系统唤醒时检测到 VPN 未运行，立即重连...");
                    StartVpnInternal();
                }
            }
        }

        private void OnSessionEnding(object sender, SessionEndingEventArgs e)
        {
            _exiting = true;
            try { if (_timer != null) _timer.Stop(); } catch { }
            CleanupBeforeExit();
        }

        private void CleanupBeforeExit()
        {
            _exiting = true;
            try { SystemEvents.PowerModeChanged -= OnPowerModeChanged; } catch { }
            try { SystemEvents.SessionEnding -= OnSessionEnding; } catch { }
            try { _timer.Stop(); _timer.Dispose(); } catch { }
            try { _vpn.Dispose(); } catch { }
            try { _pac.Dispose(); } catch { }
            try { ClashAutoSync.TrySetNjuGroup(false, null); } catch { }
            try { if (_doctorForm != null && !_doctorForm.IsDisposed) _doctorForm.Close(); } catch { }
            try { if (_dashboard != null && !_dashboard.IsDisposed) _dashboard.Close(); } catch { }
            try { _notifyIcon.Visible = false; _notifyIcon.Dispose(); } catch { }
            try { _iconConnected.Dispose(); } catch { }
            try { _iconDisconnected.Dispose(); } catch { }
        }

        private void ExitApplication()
        {
            CleanupBeforeExit();
            ExitThread();
        }
    }

    internal static class Program
    {
        private const string MutexName = @"Global\NJU_CONNECT_TRAY_MUTEX";
        private const string ShowUiEventName = @"Global\NJU_CONNECT_SHOW_UI_EVENT";

        [STAThread]
        private static void Main(string[] args)
        {
            Win32Native.EnableHighDpi();

            bool silent = false;
            if (args != null)
            {
                foreach (string a in args)
                {
                    if (string.Equals(a, "--silent", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(a, "-silent", StringComparison.OrdinalIgnoreCase))
                    {
                        silent = true;
                    }
                }
            }

            string exeDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            if (string.IsNullOrEmpty(exeDir)) exeDir = AppDomain.CurrentDomain.BaseDirectory;
            Environment.CurrentDirectory = exeDir;

            // 内置瞬态提权维护命令（仅在用户点击一键修复并确认 UAC 后触发）
            if (args != null)
            {
                foreach (string a in args)
                {
                    if (string.Equals(a, "--fix-firewall", StringComparison.OrdinalIgnoreCase))
                    {
                        bool fwOk = EnvDoctor.ApplyLoopbackFirewallRules(exeDir);
                        Environment.Exit(fwOk ? 0 : 1);
                        return;
                    }
                    if (string.Equals(a, "--fix-dynamicport", StringComparison.OrdinalIgnoreCase))
                    {
                        bool dpOk = EnvDoctor.ApplyDynamicPortFix();
                        Environment.Exit(dpOk ? 0 : 1);
                        return;
                    }
                }
            }

            bool createdNew;
            using (Mutex mutex = new Mutex(true, MutexName, out createdNew))
            {
                if (!createdNew)
                {
                    // 已在后台运行时再次打开：直接唤醒现有实例的 GUI 控制面板
                    if (!silent)
                    {
                        try
                        {
                            using (EventWaitHandle ev = EventWaitHandle.OpenExisting(ShowUiEventName))
                            {
                                ev.Set();
                            }
                        }
                        catch { }
                    }
                    return;
                }

                using (EventWaitHandle showUiEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowUiEventName))
                {
                    Application.EnableVisualStyles();
                    Application.SetCompatibleTextRenderingDefault(false);
                    Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                    Application.ThreadException += (s, e) =>
                    {
                        try { File.AppendAllText(Path.Combine(exeDir, "vpn.log"), "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] [UI-Exception] " + e.Exception + Environment.NewLine, Encoding.UTF8); } catch { }
                    };
                    AppDomain.CurrentDomain.UnhandledException += (s, e) =>
                    {
                        try { File.AppendAllText(Path.Combine(exeDir, "vpn.log"), "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] [Fatal] " + e.ExceptionObject + Environment.NewLine, Encoding.UTF8); } catch { }
                    };
                    Application.Run(new TrayAppContext(exeDir, silent, showUiEvent));
                }
            }
        }
    }

    #endregion
}
