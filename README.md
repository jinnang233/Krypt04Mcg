# Krypt04Mcg

**Experimental post-quantum encrypted chat for Minecraft Java Edition.**

**English** · [简体中文](docs/README.zh-CN.md) · [繁體中文](docs/README.zh-TW.md) · [日本語](docs/README.ja.md) · [한국어](docs/README.ko.md) · [Deutsch](docs/README.de.md) · [Français](docs/README.fr.md) · [Español](docs/README.es.md) · [Русский](docs/README.ru.md)

> [!WARNING]
> Krypt04Mcg v2(v1.0.0) is **NOT** completed.

> [!WARNING]
> This codebase was **generated with AI assistance**. Before using it in any real-world environment, carefully review the implementation, especially its cryptography, key storage, networking behavior, and dependency configuration.
>
> Whenever possible, run this software in an **ISOLATED** environment, such as a virtual machine, **to reduce the security risks associated with build artifacts, including the possibility that they were compromised by malware on the maintainer's computer.**
>
> If you discover any security issues in the code or any copyright or licensing concerns, please report them through the project's [Issues](https://github.com/jinnang233/Krypt04Mcg/issues). Thank you for your understanding.

> [!WARNING]
> Krypt04Mcg is **EXPERIMENTAL** software and has not undergone an independent security audit. Its protocol, implementation, and cryptographic design **may contain vulnerabilities or design flaws**. Do not rely on this mod to protect highly sensitive, important, or production-critical data. If you need mature, battle-tested end-to-end encrypted communication, consider using established tools such as Signal or SimpleX instead.

Krypt04Mcg v2 is a client-side mod that carries signed OpenPGP messages and Messaging Layer Security (MLS) group messages through Minecraft player chat. It supports Fabric and, where available, NeoForge. Both participants need compatible v2 clients.

## Compatibility

| | Requirements |
| --- | --- |
| Minecraft | 1.19.1–26.4 (29 supported releases) |
| Fabric | 1.19.1–26.4 |
| NeoForge | Supported targets starting at 1.20.1 |
| Java | Java 21 for Minecraft 1.x; Java 25 for 26.x |
| Server | Ordinary player chat without message rewriting or dropping; compatible relay optional |
| Configuration | Cloth Config (optional) |

[Releases](https://github.com/jinnang233/Krypt04Mcg/releases) · [Validated build targets and work in progress](HANDOFF.md)

## Features

- **Direct chat:** OpenPGP v6 certificates with selectable post-quantum or hybrid signatures and hybrid KEMs; AES-256-OCB.
- **Group chat:** MLS using Bouncy Castle 1.87 draft post-quantum and hybrid cipher suites. Interoperability requires matching suites; the current IDs are private-use placeholders.
- **Transport:** vanilla chat fragmentation, with directed Custom Payload relay support for eligible built-in messages.
- **Provider API:** external integrations can send opaque protocol bytes through ordinary player chat.
- **Configuration:** selectable OpenPGP profiles, MLS suites, obfuscation key and UI options.

### Cryptographic profiles

| Use | Available algorithms |
| --- | --- |
| OpenPGP signatures | `ML-DSA-65 + Ed25519` (default), `ML-DSA-87 + Ed448`, `SLH-DSA-SHAKE-128s` |
| OpenPGP KEMs | `ML-KEM-768 + X25519` (default), `ML-KEM-1024 + X448` |
| MLS suites | `0xF009` (default: X-Wing, ML-DSA-44), `0xF00A` (ML-KEM-768, ML-DSA-65), `0xF00B` (ML-KEM-1024, ML-DSA-87) |

## Getting started

1. Install a matching v2 JAR for your Minecraft version and loader on both clients.
2. Choose your local OpenPGP profile. The two clients may use different profiles if both support mixed-profile interoperability. Export certificates with `/k04m key export` or share them in-game on a compatible relay server.
3. Verify full certificate fingerprints through an independently trusted channel and pin each other's certificates.
4. Send direct messages with `/k04m msg <MinecraftName> <message>` or open the chat panel with **K**.
5. For MLS groups, use the in-game invitation workflow with a compatible relay, or manually exchange membership files.

See the [user and developer guide (English)](docs/USER_GUIDE.md) for exact certificate, group, configuration and Provider API procedures.

## Important limitations

- Direct OpenPGP chat does **not** have forward secrecy. Compromise of a long-term private key can expose previously recorded messages.
- Servers and players may observe ciphertext fragments, in-game sender, sizes and timing. The default obfuscation key is public; hiding a fragment is not authentication.
- Relay submission is not proof of delivery. MLS group state is transient and is cleared on disconnect or restart. Manual groups support up to eight MLS leaves.
- Built-in chat commands accept up to 4,096 UTF-8 bytes; the local signature and recipient KEM can reduce the space available for direct messages. The transport limit is 12 KiB including the outer envelope.
- v2 is incompatible with 0.x clients; create a fresh identity and verify contacts again when upgrading.

## Build from source

Use JDK 25 to run Gradle 9.8.0. Minecraft 1.x builds use a JDK 21 toolchain.

```sh
./gradlew build
./gradlew :fabric-26.4:build :neoforge-26.4:build
```

## Documentation

- [User and developer guide](docs/USER_GUIDE.md) — detailed setup, commands, transport, Provider API, migration and build instructions.
- [Architecture and security review scope](docs/architecture.md)
- [Build validation and handoff notes](HANDOFF.md)
