# 状态与限制

[English](../en/status.md) | **简体中文** · [文档索引](index.md) · [快速开始](quick-start.md)

本页记录当前代码树的状态。**它不是 v1.0.0 完成声明，也不声明六项产品要求已经达成。** v1.0.0 版本元数据和打包候选已经存在，但性能优势、反探测资格、完整六平台交付和生产就绪仍未完成。这些边界背后的契约见[协议与模式](protocols.md)和[安全与信任](security.md)。

## 状态一览

| 领域 | 当前状态 | 边界 |
| :--- | :--- | :--- |
| **CLI 与 ServerHost 核心** | 已接线：LegacyV0 TCP 出口、回环 HTTP/SOCKS5 代理、策略/节点池、bearer 令牌、严格 JSON、失败关闭允许列表 | 前台进程；没有安装程序、服务管理器或生产资格 |
| **UDP DATAGRAM** | LegacyV0 中两端显式启用后可用 | 仅尽力而为；Linux 高吞吐使用需要操作者设置 `net.core.rmem_max >= 32 MiB` |
| **QUIC-FEC/1 TCP** | CLI/ServerHost 中显式启用；ALPN `ts1-quic-fec/1` | 仅 TCP；UDP CDF 失败关闭；未接入 Desktop；不声明速度/反探测优势 |
| **QUIC-UDP-FEC/1** | CLI/ServerHost 中的实验性显式启用；模式 `tail`、`block`、`both` | 尽力而为修复，尚无报告帧，无基准声明 |
| **HTTP/3 伪装配置档案** | CLI、ServerHost 与 Desktop 已接线；客户端可选 `u2Look` | 仅 TCP 出口；无 WebTransport/0-RTT/H3 数据报；`u2Look` 回环吞吐约比原生 MsQuic 慢 2 倍；反探测评估未通过 |
| **QUIC-L3/1 原始 IP** | CLI/ServerHost 中显式启用 | 下文的平台证据和缺口；尚未作为通用 L3 实现被接受 |
| **旧版 Windows TUN** | 显式前台 CLI 功能切片（仅数字 IPv4 TCP） | 仅注入替身测试；未验证真实 Wintun 或真实路由变更 |
| **Desktop** | 便携归档中的未签名 Avalonia 开发者预览 | 仅 LegacyV0 TCP 与显式 `http3Exit`；无 FEC、TUN、系统代理、Fake-IP、局域网共享、L3 或持久化 |
| **Android** | 调试签名预览 APK，已通过构建验证 | 未验证设备/模拟器运行时、原生库加载、VPN 同意、DNS 代理、Keystore 凭证存储或发布签名 |
| **iOS** | 使用静态 MsQuic/OpenSSL 的未签名模拟器构建，55 个受管测试 | 未验证设备/模拟器运行时、签名、描述文件或配置 UI |
| **打包** | `v1.0.0` 版本元数据；未签名便携归档和带标签的移动预览 | 没有带标签的 GitHub Release、签名安装程序/MSI/DEB/RPM/PKG、OS 服务或生产资格 |

## CI 与本地检查

- 代码树在两个解决方案中共有 **102 个项目**：`TsubasaSharp.slnx` 中 95 个（51 个源码、44 个测试），移动解决方案中 7 个（5 个源码、2 个测试）。
- `docs/en` 与 `docs/zh-CN` 下共有 **19 对文档页面**，加上两个 README。`scripts/ci/check-docs.py` 检查链接、锚点和中英文结构对齐；`scripts/ci/check-v1-tree.py` 检查项目/代码树边界；`scripts/v1/privacy-scan.py --tracked` 扫描已跟踪文件中的隐私数据。
- CI 工作流（`.github/workflows/ci.yml`）有 **九个任务定义，展开为十七个任务**，包括 Windows/Ubuntu/macOS 原生任务、ARM64 交叉构建、移动预览、五个桌面 RID 的打包和汇总发布索引。
- `origin/main` 最后记录的托管全绿 CI 是 **运行 52965820860，提交 `4c610085`**，覆盖包括 iOS、隐私扫描、macOS 门禁和 CodeQL 在内的所有任务。
- 本地 main **`d1094982`** 比 `origin/main` 领先两次合并：`54e15f4e`（Windows 双栈 L3 客户端加 WinDivert 网关 E2E 门禁）和 `d1094982`（仅测试的 UDP-FEC tail 偶发失败修复）。它通过了本地 docs/tree/privacy/build 检查，但**尚未运行托管 CI**。
- 打包运行 **52912422508，提交 `00f51fe1`** 通过 17/17，包括五个原生 smoke、预览和发布索引。这些产物是未签名便携归档和预览，不是安装程序。

## 分平台 L3 证据

| 平台/路径 | 证据 | 仍未完成 |
| :--- | :--- | :--- |
| Linux 客户端全路径 | 已审查提交 `0b99e044` 于 2026-12-30 通过真实客户端 TUN + `L3TunHost` + QUIC + 内核网关 + TCP/UDP/ICMP 目标，包括干净的 `StopAsync` 回滚（journal `RolledBack`，265 条记录） | 不声明适用于每个 Linux 内核/主机；操作者必须使用受支持的网关配置 |
| Linux 与 macOS 14+ 服务端网关 | 内核网关路径处理 IPv4/IPv6 NAT 与 ICMP/ICMPv6 错误；在 CI 和已审查运行中有门禁 | macOS LaunchDaemon 打包/签名未验证；部分平台防火墙/路由细节仅用于测试范围 |
| Windows 客户端（Wintun） | 通过提权的真实 Wintun 地址/路由事务门禁；Windows 客户端经 WSL2 Linux 内核网关在 CI `52966391122`（提交 `afe19e14`）和合并后的 CI `52969721498` 通过双栈 IPv4/IPv6 套接字级 E2E | Windows 客户端到 Windows WinDivert 服务端同拓扑未验证；Windows 全隧道路由仅计划/假系统测试 |
| Windows WinDivert 服务端网关 | 配合 WSL2 Linux 客户端在 CI `52957182717`（提交 `10541758`）和 CI `52969721541` 通过真实双栈主机路径门禁；操作者提供 WinDivert 2.2.2 | 不是 WFP 内核 NAT；不合成 ICMP；发布/LGPL 批准待定；同主机 Windows 客户端→服务端未验证 |
| macOS 客户端（utun） | 通过提权的真实 utun 地址/路由事务门禁（CI `52734662828`：157/157 非特权 + 3/3 特权测试，在 main `650bcc98` 重跑 `52740444092`） | 单台 macOS 主机上路由的 `L3TunHost` 客户端加网关 E2E 受单一 XNU FIB 阻塞；macOS 全隧道路由仅计划/假系统测试 |
| macOS 服务端网关 | 支持双栈，并针对 XNU 丢弃错误 BUG 实现有界 C# IPv4 Fragmentation Needed 回退（真实门禁运行 `52879994546`）；服务端网关加 MsQuic 客户端会话原始数据包切片在运行 `52956904443` 通过 | 尚未作为 M2-M 被接受；单主机路由 E2E 和 LaunchDaemon 打包/签名未验证 |

## 打包与平台预览

- 存在 `win-x64`、`linux-x64`、`linux-arm64`、`osx-x64` 和 `osx-arm64` 的便携归档。它们包含 CLI、ServerHost 和 Desktop 预览，且未签名。
- Android 是**调试签名的预览 APK**，来自共享移动核心（记录构建中 106 个受管 + 4 个原生门控 = 110 个测试；CI 运行 `52746219529`，提交 `e7e0beae`，11/11 任务）。没有设备/模拟器运行时、VPN 同意、DNS 代理、Keystore 凭证存储或发布签名证据。
- iOS 是**未签名模拟器预览**，使用带固定版本的静态 MsQuic/OpenSSL，包含 55 个受管测试（CI 运行 `52771984168`，提交 `9db1e6a4`，12 个任务）。没有设备/模拟器运行时、签名、描述文件或配置 UI 证据。
- 没有带标签的 GitHub Release，也没有签名安装程序、MSI、DEB、RPM、PKG 或 OS 服务。打包候选不是可交付发布版。

## 尚未达成的硬性要求

- **在丢包和延迟路径上 TCP 模式击败 VLESS：** 没有记录此类基准证据；`u2Look` 大文件回环吞吐约比原生 MsQuic 慢 2 倍。
- **公平 UDP 模式下击败 Hysteria2：** UDP DATAGRAM 是尽力而为，QUIC-UDP-FEC/1 是实验性的；尚未确立公平模式胜出。
- **保持不低于上游 Tsubasa：** 本代码树没有记录完成的对比资格验证。
- **完整 L3：** Linux 全路径、Windows 双栈客户端和 WinDivert/Linux 网关切片有证据，但 Windows 客户端→Windows 服务端同拓扑、Windows/macOS 全隧道路由、生产网关打包/签名和 WinDivert 发布批准仍未完成。
- **反探测优势：** 明确尚未通过；`u2Look` 加固不完整，也不声明最终评估通过。
- **六平台交付：** 构建/发布覆盖五个桌面 RID，加上 Android 和 iOS 预览及其上述运行时缺口；签名安装程序、服务和正式发布均缺失。
- **v1 完成：** 未声明。v1.0.0 版本元数据只是打包候选。

## 复现本地检查

```powershell
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/v1/privacy-scan.py --tracked
```

构建和原生测试要求见[开发与测试](development.md)和[安装与运行要求](install.md)。运维缺口见 [CLI 参考](cli.md)、[服务端配置](server.md)、[客户端配置](client.md)、[QUIC-L3/1 主机显式启用](l3-host.md)、[Windows TUN 显式启用](windows-tun.md)和[故障排查](troubleshooting.md)。

---

[English](../en/status.md) | **简体中文** · [文档索引](index.md)