# Tsubasa-Sharp 文档

[English](../en/index.md) · **简体中文** · [项目 README](../../README.zh-CN.md)

> **开发状态。** Tsubasa-Sharp 处于独立 v1 实现的基础阶段。它**不是已发布的 v1.0.0**，也**没有可安装或可部署的产品**。仓库包含相互独立的库、局部原型与两个有界的开发宿主切片，尚无完整可运行宿主。

## 文档

- [项目状态](status.md) — 当前已有内容、仍属计划的能力，以及尚未证明的事项。
- [架构](architecture.md) — 计划中的端到端形态、当前模块边界、有界宿主切片与尚未接线的接缝。
- [模块参考](modules.md) — 当前各库、工具与原型的范围和限制。
- [安全模型](security.md) — 设计上的检查、边界与测试注意事项。
- [开发与测试](development.md) — 环境要求、构建与测试命令，以及测试不能证明什么。

## 项目现状

当前开发线包括 TS1 协议核心、带版本的 V1.Config 契约及独立的 v1 模块：Cover、Auth、ACME、Policy、RuleSets、DNS、Nodes、Identity、Entry、H3Bridge、Diagnostics 与 Session，另有局部网关库 V1.Gateway 与 KernelGateway 以及共享支撑库。V1.HttpLane.Hosting 提供 HTTP/2 通道载体适配器与会话宿主；RuleSets.Builtin、Policy.RuleSets 与 RuleSets.Update 提供内嵌规则数据、策略适配器与纯数据的规则集更新。

两个有界宿主切片使用 V1.Config。可执行的 V1.ServerHost 根据显式服务器配置提供 Kestrel HTTPS Cover，但没有 TS1 数据面、Auth 或 ACME 集成。V1.ClientHost 库可使用调用方注入的载体工厂与安全闸门，为回环 TCP 代理流驱动 Policy、Entry 与 TS1 会话运行时；它没有可执行文件或自带的生产级载体。两者不是单一的完整宿主。Go HTTP/3 边缘仍未接入会话运行时，DNS/UDP/TUN 捕获、系统代理、局域网共享与生产级载体验证仍然缺位或未经证明。

没有安装器、桌面或移动客户端、受支持的产品 CLI、服务、管理界面、发布包或受支持的部署方式。计划中的能力均标注为计划；草案行为与未经验证的功能不会被写成已有功能。

尚无生产级 QUIC 或 TCP 吞吐结果，没有已证明的抗检测能力，没有经过验证的六平台支持，也没有完成的产品可用性验收。已记录的测试尚未完成 TLS 1.3 握手。

v1 是全新设计，不兼容早期 Tsubasa-Sharp 的服务器、配置档案、配置、分享链接、API 或线协议，也不包含兼容模式或迁移导入器。

要了解“已有”与“未有”的准确边界，请先读[项目状态](status.md)。
