# Tsubasa-Sharp 文档

**简体中文** | [English](../en/index.md) · [项目 README](../../README.zh-CN.md)

本页是 Tsubasa-Sharp 最终用户与开发者文档的入口，说明 **v0.7.0** 的组件、平台支持和验证边界。精确选项见 [CLI 参考](cli.md)，配置字段见[配置](configuration.md)，协议细节见[协议](protocol.md)。

兼容参考是 upstream `tsubasa` `14fe23b6` / `yamabiko` `f1d997d`（v313.05）。这是独立 C# 实现，未内嵌上游源码；固定参考版本不等于所有可选功能都完成真实二进制互操作验证，本发布也不作实测性能对等声明。

**上游兼容性截止版本：** v0.7.0 是最后一个具有上游兼容性的 Tsubasa-Sharp 版本。后续版本不再承诺兼容上游 Tsubasa 协议或线协议。

## 文档地图

| 页面 | 内容 |
| --- | --- |
| [快速开始](getting-started.md) | 安装、启动服务端、首次连接、验证连通性 |
| [服务端](server.md) | `setup server`、统一 `serve` 网关、密钥环、控制 API 与自更新宿主 |
| [Linux 内核网关](kernel-gateway.md) | 可选 Linux TUN/转发/NAT 后端、策略、事务与清理 |
| [客户端](client.md) | 桌面 GUI 与捕获方式、Android 与 iOS、CLI 客户端 |
| [CLI 参考](cli.md) | 全部命令、选项、控制输出、JSON 与退出码 |
| [配置](configuration.md) | 服务端 schema 版本 6、调优、客户端档案、桌面首选项、恢复账本与更新信任 |
| [协议](protocol.md) | 公开能力位、Transport、raw-IP Layer 3、流与数据报、Look/obfs、上游互操作 |
| [安全与隐私](security.md) | 信任模型、密码学、机密、权限、签名与漏洞报告 |
| [开发](development.md) | 工具链、构建、测试、互操作/性能脚本、CI 与发布 |
| [运维与故障排查](operations.md) | 诊断、服务、TUN 恢复、系统代理恢复、更新与常见故障 |

## v0.7.0 的能力

- **raw-IP Layer 3 TUN。** `tsubasa-sharp tun` 打开系统 TUN 设备，经认证 Transport 承载完整 IPv4/IPv6 TCP、UDP 与 ICMP 包；桌面与移动客户端提供各自的操作系统接口。
- **统一服务端。** `tsubasa-sharp serve` 在同一监听器、密钥环和认证准入上提供 raw-IP Layer 3 网关及上游兼容的流中继（`streams=true` 时）。
- **本地代理与中继。** `socks5` 提供 SOCKS5 CONNECT、UDP ASSOCIATE 与混合 HTTP，`http` 只提供 HTTP，`relay` 作为独立出口或测量用的 `--next` 中间节点；均通过 CapStream 流层和选定载体工作。
- **协议与传输。** 公开能力含 CapPq、CapStream、CapDatagram、Cap310/Cap312、CapWaits 与 CapProbed；可选 CapAlong 标记编号 FEC 符号，CapBack/CapTwoKeys/CapAnyCut 服务 Look（AnyCut 重组按对端 MSS 任意切分的 TLS 记录 Look 回复；未协商该位的对端收到完整首个 1400 字节前缀），CapHops/CapCarry 服务中继，CapDatagramPacket 承载流数据报；可选的 Mesh 运行时使用单独的私有能力。强制 ML-KEM-768 混合交换，协商短头，支持 FEC/HARQ/重排、路径 MTU 探测与校准、多路径和显式尾部修复。
- **可选外层。** UDP 或不可靠 fake-TCP、自动载体选择、PSK 混淆、QUIC/TLS 记录形状的 Look、额外路径、可选的数据路径拥塞控制与 pacing、逐路径时序记分卡、经中继的 CapHops 与 `--carry-listen`/`--via` 的 CapCarry。
- **网关选择。** 默认用户态网关转发 TCP/UDP、解析 DNS、应答网关本地 ICMP echo；Linux 的 `gateway.mode: kernel|auto` 另提供内核 TUN/NAT 后端，包括事务设置、UDP 全锥、策略表与崩溃日志恢复。
- **运维与更新。** `serve` 提供状态、用户、流、受保护重载与按需启用的签名自更新端点；显式 `self-update` 试验、确认、健康评估、回滚与恢复由核心、CLI 和服务端宿主提供，需要运营者提供的 feed 与信任材料。`settings describe --json` 展示客户端/服务端共享调优目录。`mesh` 命令组提供离线的本地身份、成员、映射、邀请与分享工具。按需启用的 `serve --mesh DIR` 宿主在提供 `--control` 时通过 `GET /v1/mesh` 增加签名映射交换与撤销；当前没有 Mesh 客户端运行时或界面、数据面、DHT、打洞或出口转发，分享额度也不会被强制执行。
- **桌面与移动。** 桌面应用提供 TUN、系统代理、仅本地代理，档案编辑器支持路由、重连策略和受支持的档案调优，服务器工作区可编辑保存的网关模式、内核网关字段、调优与防火墙，并支持服务器运行覆盖和就绪检查；仪表盘与服务器工作区还提供仅本次启动的覆盖，不写入持久配置。Android/iOS 使用 raw-IP Transport 客户端。实体设备验证取决于目标环境与签名配置，移动端没有应用内更新。

## 验证边界

| 领域 | 状态 |
| --- | --- |
| 线协议兼容 | 参考 upstream `tsubasa` `14fe23b6` / `yamabiko` `f1d997d`（v313.05）；独立实现且未内嵌上游源码，固定参考不代表所有可选功能都有真实二进制互操作证据；选定的 Look 互操作场景（含多路径）通过 |
| 性能 | 不作实测性能对等声明。功能测试不构成吞吐、延迟或 CPU 成本结论；可选载体、拥塞控制与 pacing 取决于部署环境，不保证具体性能 |
| Linux 用户态实验 | 真实主机隔离网络命名空间中运行打包的客户端/服务端，覆盖终端与 DNS-sink 检查；覆盖不普遍，限制见[实验说明](../../scripts/lab/README.md) |
| 内核网关与加固 | Linux 内核激活由规划器与单元测试覆盖，而非上述用户态实验；服务/发布打包与 Windows 服务路径由自动化或夹具验证，实机启用需在目标环境验证 |
| 硬件 | 提权 TUN、真实网络上的 fake-TCP 与移动包隧道需要按操作系统和设备验证；上述用户态实验不替代这些检查，iOS 隧道扩展须匹配签名授权 |
| 功能边界 | Look、形状校准、obfs、多路径与拥塞控制是可选机制；不提供审查规避、匿名或可用率保证 |

详见[安全与隐私](security.md)与[开发](development.md)；返回[快速开始](getting-started.md)开始安装。

相关文件：[发布与打包](../../packaging/README.md)、[更新 feed 约定](../../packaging/UPDATE-CONTRACT.md)、[第三方声明](../../THIRD-PARTY-NOTICES.md)、[许可证](../../LICENSE)。
