# Krypt04Mcg

**适用于 Minecraft Java 版的实验性后量子加密聊天模组。**

[English](../README.md) · **简体中文** · [繁體中文](README.zh-TW.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · [Français](README.fr.md) · [Español](README.es.md) · [Русский](README.ru.md)

> [!WARNING]
> Krypt04Mcg v2（v1.0.0）**尚未完成**。

> [!WARNING]
> 本项目的代码库由 **AI 辅助生成**。在实际环境中使用前，请仔细审查其实现，尤其是密码学、密钥存储、网络行为和依赖配置。
>
> 如有可能，请在虚拟机等 **隔离环境** 中运行本软件，**以降低构建产物所带来的安全风险，包括维护者计算机上的恶意软件可能污染构建产物的风险。**
>
> 如发现代码安全问题、版权或许可证方面的问题，请通过项目的 [Issues](https://github.com/jinnang233/Krypt04Mcg/issues) 报告。感谢理解。

> [!WARNING]
> Krypt04Mcg 是**实验性**软件，尚未经过独立安全审计。其协议、实现和密码学设计**可能存在漏洞或设计缺陷**。请勿依赖此模组保护高度敏感、重要或生产关键数据。如果需要成熟且经过实践检验的端到端加密通信，请考虑 Signal 或 SimpleX 等成熟工具。

Krypt04Mcg v2 是一个客户端模组，通过 Minecraft 玩家聊天传输带签名的 OpenPGP 消息和 Messaging Layer Security（MLS）群组消息。支持 Fabric 以及可用版本的 NeoForge，通信双方需要兼容的 v2 客户端。

## 兼容性

| 项目 | 要求 |
| --- | --- |
| Minecraft | 1.19.1–26.4（29 个受支持版本） |
| Fabric | 1.19.1–26.4 |
| NeoForge | 从 1.20.1 起的受支持目标 |
| Java | Minecraft 1.x 使用 Java 21；26.x 使用 Java 25 |
| 服务端 | 不改写或丢弃普通玩家聊天消息；可选兼容的中继 |
| 配置 | Cloth Config（可选） |

[发行版](https://github.com/jinnang233/Krypt04Mcg/releases) · [已验证的构建目标与开发进度](../HANDOFF.md)

## 功能

- **私聊：** OpenPGP v6 证书、可选后量子或混合签名和混合 KEM，使用 AES-256-OCB。
- **群聊：** MLS，使用 Bouncy Castle 1.87 的后量子及混合密码套件草案。互操作需要匹配套件，当前 ID 为私用占位值。
- **传输：** 原版聊天分片，符合条件的内置消息支持定向 Custom Payload 中继。
- **Provider API：** 外部集成可通过普通玩家聊天传输不透明的协议字节。
- **配置：** 可选 OpenPGP 配置档、MLS 套件、混淆密钥和界面选项。

### 密码学配置

| 用途 | 可用算法 |
| --- | --- |
| OpenPGP 签名 | `ML-DSA-65 + Ed25519` (默认), `ML-DSA-87 + Ed448`, `SLH-DSA-SHAKE-128s` |
| OpenPGP KEM | `ML-KEM-768 + X25519` (默认), `ML-KEM-1024 + X448` |
| MLS 套件 | `0xF009` (默认: X-Wing, ML-DSA-44), `0xF00A` (ML-KEM-768, ML-DSA-65), `0xF00B` (ML-KEM-1024, ML-DSA-87) |

## 快速入门

1. 通信双方安装与 Minecraft 版本及加载器匹配的 v2 JAR。
2. 选择自己的 OpenPGP 配置档。如果双方客户端都支持跨配置档互操作，可以使用不同的配置档。使用 `/k04m key export` 导出证书，或在兼容的中继服务器内分享证书。
3. 通过独立可信的渠道核对完整证书指纹，并相互固定证书。
4. 使用 `/k04m msg <MinecraftName> <message>` 私聊，或按 **K** 打开聊天面板。
5. MLS 群组可通过兼容中继在游戏内邀请成员，也可手动交换成员资格文件。

证书、群组、配置和 Provider API 的详细操作请参阅[用户与开发者指南（英文）](USER_GUIDE.md)。

## 重要限制

- OpenPGP 私聊**不具备前向保密性**；长期私钥泄露可能导致此前记录的消息被解密。
- 服务端和玩家可能观察到密文分片、游戏内发送者、大小和时序。默认混淆密钥是公开的，隐藏分片不等于认证。
- 中继提交不代表送达。MLS 群组状态是临时的，断开连接或重启时清除。手动群组最多支持 8 个 MLS 叶节点。
- 内置聊天命令最多接受 4,096 字节 UTF-8 数据；本地签名和收件人的 KEM 可能减少私聊消息可用空间。传输上限为 12 KiB（含外层封装）。
- v2 与 0.x 客户端不兼容；升级时请创建新身份并重新验证联系人。

## 从源码构建

使用 JDK 25 运行 Gradle 9.8.0。Minecraft 1.x 构建使用 JDK 21 工具链。

```sh
./gradlew build
./gradlew :fabric-26.4:build :neoforge-26.4:build
```

## 文档

- [用户与开发者指南（英文）](USER_GUIDE.md) — 详细安装配置、命令、传输、Provider API、迁移与构建说明。
- [架构与安全审查范围（英文）](architecture.md)
- [构建验证与交接记录（英文）](../HANDOFF.md)
