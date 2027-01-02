# v1.0.0 发布检查清单

**简体中文** | [English](../en/release-checklist.md) · [文档索引](index.md) · [发布说明](release-notes.md)

> [!IMPORTANT]
> 状态：**尚不能为 v1.0.0 打 tag 或发布。** 本清单于 2027-01-02 针对 main `e5dfbe80` 与 `v1/agent/release-prep` 清理分支评估。见[状态与限制](status.md)与[发布说明](release-notes.md)。

## 门禁摘要

| 范围 | 状态 | 证据与下一步 |
| :--- | :--- | :--- |
| 版本元数据 | 候选版已满足 | `Directory.Build.props`、移动显示版本、`global.json` 与 `packaging/release/inputs.json` 一致为 1.0.0 与 SDK 11.0.101。不存在 v1.0.0 tag 或 Release。 |
| 仓库守卫 | release-prep 上已通过 | `check-v1-tree.py`：112 个项目；`check-docs.py`：33 对页面；检查器自测 17 项通过；打包单测 20/20；`privacy-scan.py --tracked`：0 条发现；固定 MsQuic manifest：10 个目标。冻结提交上重跑。 |
| 本地 win-x64 归档 | 干净 e5dfbe80 上已记录；本次清理后须重建 | 先前只读审计记录了本地构建与 8/8 smoke 通过：1,256 个文件、80 个 SBOM 组件、zip 189,842,168 字节、SHA-256 `ca1f2c9860c88e79e2ea191094ef7b48988cc66a479aa844839eafb5c8038a59`。release-prep 的模板与文档改动晚于该归档；从最终提交重建。 |
| 托管 CI | 未关闭 | `e5dfbe80` 没有 `ci.yml` 运行；只有 CodeQL 成功完成（run `53268674120`）。最近托管 `ci.yml` 运行（`53166745466`、`53141864976`）失败或早于收敛。必须在冻结候选上获得全绿矩阵，或获批并记录精简矩阵；release-prep 没有触发 CI。 |
| 其余桌面 RID 与 release index | 未关闭 | 未在本候选上重验 linux-x64、linux-arm64、osx-x64、osx-arm64 构建/smoke、七归档 `release_index.py` 汇总与托管打包矩阵。Windows ARM64 不在分发范围。 |
| 签名、安装器与更新 | 未关闭 | 只有未签名便携归档，以及明确标注的 Android 调试签名/未签名 iOS 模拟器预览。不存在 Authenticode、公证、Apple/Google 发布签名、MSI/DEB/RPM/PKG、桌面应用包、自动更新通道或商店上传。 |
| 真实网络与 OS 功能 | 未关闭 | 真实 Linux TUN / 提权 Windows WinDivert `lossyWan` 端到端、更多同窗 UDP cond2 证据、T1 auto 高/低带宽 A1、Windows/macOS 特权 L3 重验与 TCP/UDP-only nftables 隔离均未验证。不存在 OS 级 kill switch、DNS 监听器/系统 DNS 接管或 Fake-IP；系统代理变更、Linux 调优与真实 OS 服务安装/运行时未过门。 |
| 移动预览 | 未关闭 | Android 与 iOS 仅为构建/预览。未验证设备/模拟器运行时、VPN 授权、原生库加载、DNS 代理、Keystore、App Group 运行时、provisioning 或商店签名。移动归档需要独立的 NuGet/许可 pass。 |
| Desktop 原生验收 | 未关闭 | 已记录的 Desktop.Tests 98/0/0 与无头帧不是真实窗口、DPI/字体缩放、多显示器、IME 或屏幕阅读器证据。GUI 实际出站 StreamCoreV1 与启动 GUI 的归档 smoke 仍未验证。 |
| 性能、公平性与抗检测 | 未关闭 | 没有通过硬门的 gate-eligible 证据；C1 未通过（low-spec smoke 不是门禁，也没有获批准的抓包、保管人、模型、R1/R2 裁决或盲留出）；没有合格的同栈 Tsubasa、Hysteria2 或 VLESS/REALITY 对比。FastTCP、`lossyWan` 与 T1 auto 仍为显式 opt-in。 |
| 法律与合规 | 未关闭 | 没有发布负责人/法务签署。须复核 AGPL-3.0-only 分发、LGPL-2.1-only 义务（含 VpnHood）、第三方声明、桌面 SBOM/许可与移动预览声明。WinDivert 2.2.2 仍暂停，未 vendored、未打包，也不在 manifest/SBOM 中。 |
| 打 tag 与发布 | 未关闭 | 不存在 v1.0.0 tag 或 GitHub Release；`release_index.py` 写入 `taggedRelease=false` 与 `publishedRelease=false`。全部门禁关闭后由维护者创建 tag/Release。 |

## 打 tag 与发布前必须完成

1. 冻结最终提交并确认 `inputs.json`、版本元数据与两份文档模板一致；默认保持 `streamCoreV1` + `tcpFallback: true` 两级配置。
2. 在该提交上获得全绿托管 `ci.yml` 矩阵，或记录由发布负责人明确批准并说明所有例外的矩阵。不要用本地 win-x64 证据代替托管 CI。
3. 构建并 smoke 全部五个桌面归档、打包 Android/iOS 预览，并用 `release_index.py` 验证全部七个资产；把归档、侧车、manifest、SBOM 与日志保存在持久、按哈希寻址的存储中。
4. 在冻结提交上重跑 `check-v1-tree.py`、`check-docs.py`、`test_check_docs.py`、`privacy-scan.py --tracked`、打包单测、`stage-msquic.py --check-manifest` 与 `git diff --check`。
5. 关闭或明确界定真实网络、桌面原生、移动运行时/签名与法律/合规项；除非完成 WinDivert 的声明/源码获取义务与 T2 资格，否则确认它仍不随包。
6. 发布负责人批准后，手动创建 v1.0.0 tag 与 GitHub Release，沿用上面的候选版限制说明；不要让 `release_index.py` 或分支 push 自动创建它们。

## 证据边界

- release-prep 只重跑仓库守卫、打包单测与静态检查；没有运行完整产品测试套件、托管 CI、原生 GUI、真实 TUN/WinDivert/L3 测试或完整归档重建。
- 干净 `e5dfbe80` 的本地 win-x64 归档是本次清理之前打包路径的有用证据，不是最终分支提交的资格验证。模板/文档改动后必须重新构建归档并 smoke。
- low-spec C1 smoke、Desktop 无头帧、移动构建与已记录的交付提交测试计数只是辅助记录，不能关闭上面的门禁。

---

**简体中文** | [English](../en/release-checklist.md) · [文档索引](index.md) · [发布说明](release-notes.md)
