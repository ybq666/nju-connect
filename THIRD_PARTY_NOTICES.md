# 第三方开源组件声明 (Third-Party Notices)

本项目的原创代码（包括但不限于 `NjuVpnTray.cs`、编译构建脚本、PAC/Clash 分流配置及文档）遵循仓库根目录的 [MIT License](LICENSE) 开源。

为了让用户能够**开箱即用**，本项目的 GitHub Releases 完整压缩包（`nju-connect-*-win-x64.zip`）与运行时自动核心拉取机制会独立分发或下载以下第三方开源可执行程序：

---

## zju-connect

- **项目名称**：`zju-connect`
- **版本**：`v1.3.1`（Windows `amd64` 预编译原版二进制 `zju-connect.exe`）
- **上游仓库与完整源码地址**：https://github.com/Mythologyli/zju-connect （对应版本标签：https://github.com/Mythologyli/zju-connect/tree/v1.3.1）
- **开源许可证**：GNU Affero General Public License v3.0（`AGPL-3.0`）
- **完整许可证文本**：随本仓库及 Release 压缩包一并附带于 [licenses/zju-connect-AGPL-3.0.txt](licenses/zju-connect-AGPL-3.0.txt)
- **官方原版 `zju-connect.exe` (`v1.3.1`, Windows `amd64`) SHA-256 校验值**：
  ```text
  AEE7D8DBBF4DB98FBFF2B36D657094D95F3F6209DC3168914C62AEA01A8732BE
  ```

### 合规与聚合边界说明

1. `zju-connect.exe` 为上游官方 Release 发布的**未经修改的原版独立可执行程序**；
2. `NjuVpnTray.exe`（MIT 协议）与 `zju-connect.exe`（AGPL-3.0 协议）之间**不存在任何静态或动态代码链接**，二者作为各自独立的操作系统进程运行，仅通过标准命令行参数与标准输入/输出（`stdin`/`stdout`）通信，属于 GPL/AGPL 定义的独立程序聚合体（Mere Aggregation）；
3. 若你对 `zju-connect` 本身进行了修改或再分发，请务必严格遵守其 [AGPL-3.0](licenses/zju-connect-AGPL-3.0.txt) 许可证条款。
