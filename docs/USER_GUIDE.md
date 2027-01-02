# Krypt04Mcg — User and developer guide

[Back to README](../README.md)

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

Krypt04Mcg is an experimental client mod for Minecraft Java Edition, supporting versions from 1.19.1 through 26.4 on Fabric and, where available, NeoForge, with Java 21 or Java 25 depending on the Minecraft version. It carries signed OpenPGP messages and MLS group messages in Minecraft player chat. Players need the v2 mod and a server that delivers ordinary player chat without rewriting or dropping the message body. The mod uses vanilla chat and hides echoes of fragments it recently sent. Incoming lines that match the complete transport fragment format are hidden before reassembly. Ordinary chat remains visible unless it exactly matches that format. Hiding a line does not authenticate the fragment. The server still receives the fragment lines.

This release has not been independently audited. The server and players can observe ciphertext fragments, the in-game sender, their size, and their timing. The default obfuscation key is public. It hides protocol headers from casual inspection and supplies no evidence of who sent a message.

## Direct chat

OpenPGP uses RFC 9980 with v6 keys. Selectable profiles pair a post-quantum or post-quantum hybrid signature (`ML-DSA-65 + Ed25519`, `ML-DSA-87 + Ed448`, or `SLH-DSA-SHAKE-128s`) with a post-quantum hybrid KEM (`ML-KEM-768 + X25519` or `ML-KEM-1024 + X448`), defaulting to `ML-DSA-65 + Ed25519` and `ML-KEM-768 + X25519`. Each player chooses a local key profile. The sender signs with their own key and encrypts to the recipient’s pinned certificate. The receiver checks the sender’s signature against the pinned sender certificate and requires AES-256-OCB in SEIPDv2 with the local hybrid KEM for every recipient. Both clients must support mixed profiles to use different settings.

Switching your profile selects a separate local secret. Share your new certificate and have contacts verify its fingerprint before replacing your pin. Your own contact list stays available. New pins live in `contacts/pinned/<player>.asc`. A single older pin for a player still works. If multiple legacy files exist for that name, verify the intended fingerprint and explicitly re-import the certificate. This takes precedence over all older copies. When manually removing a pin, remove any older copies for the player too. The previous `secret.asc` and per-profile `secret-pq*.asc` files stay in place.

### Share certificates in-game

Both players need a v2 client with certificate sharing and a server relaying `krypt04mcg:public_key` such as Krypt04Mcg-plugin 1.9.0.

1. Run `/k04m key share <MinecraftName>` to send your public certificate to an online player. Each player shares their own certificate.
2. The recipient sees the sender and a clickable fingerprint. Compare the full fingerprint through an independently trusted channel. The offer expires after two minutes.
3. Run `/k04m key accept <MinecraftName> <fingerprint>` with the verified fingerprint. To replace an existing pin, append `replace` after the fingerprint.
4. Once both certificates are pinned, use `/k04m msg <MinecraftName> <message>` or the chat panel.

### Exchange certificate files

1. Run `/k04m key export`. The mod creates or reads your OpenPGP key and prints the fingerprint and path to `public.asc`. The separate `secret-pq.asc` file is managed by the mod's protected local storage.
2. Exchange `public.asc` files with your contact. Verify the full OpenPGP fingerprint through a trusted channel. Place the contact's public certificate in your account directory as `contact.asc`.
3. Run `/k04m key import <MinecraftName> <fingerprint>` for that contact. Both players need to pin the other's certificate. Importing again with a verified fingerprint replaces that player's pin.
4. Send with `/k04m msg <MinecraftName> <message>`, or press **K** and select a contact. The send notice and progress bar report local submission. The receiver checks the expected sender's pin, message integrity, a recent signature and its intended-recipient fingerprint before displaying the plaintext.

OpenPGP direct chat has no forward secrecy. Compromise of a long-term private key can expose previously recorded messages encrypted to that key. The replay cache is bounded and in memory. The signature freshness window still applies after restarting.

## Group chat

Groups use Bouncy Castle 1.87's draft post-quantum or post-quantum hybrid MLS suites where both KEM and signature resist quantum attacks: `0xF009` (default: X-Wing `ML-KEM-768 + X25519`, ChaCha20-Poly1305, HKDF-SHA-384 and `ML-DSA-44`), `0xF00A` (`ML-KEM-768`, AES-256-GCM, HKDF-SHA-384 and `ML-DSA-65`), or `0xF00B` (`ML-KEM-1024`, AES-256-GCM, HKDF-SHA-384 and `ML-DSA-87`). These suite IDs are private-use placeholders from Bouncy Castle. Interoperability requires every group member to configure the same suite ID. Recreate groups from previous builds and generate new enrollment files when changing suites.

### In-game invitations

On a server with the Krypt04Mcg chat relay, update all clients and create a fresh group. The operator and each invitee first import and verify each other's OpenPGP fingerprints. Use matching MLS suites and transport keys. Keep members connected during membership changes.

1. The operator runs `/k04m mls create` and then `/k04m mls invite <player>`.
2. The player clicks the accept command in the invitation or runs `/k04m mls accept <operator>`. Invitations expire after five minutes. The KeyPackage, Welcome and updates for existing members are exchanged automatically.
3. After joining, send with `/k04m groupmsg <message>` or select **#mls** in the chat panel. The operator can use `/k04m mls status` and `/k04m mls remove <leaf>` to remove a member. The operator's client sends the Commit to the group.

The chat HUD and chat panel show the player name bound to the verified member who signed the message. The author is taken from the current MLS group tree, so relay forwarding does not change the displayed name.

On a relay-enabled connection, group messages are sent to the current members over Custom Payload. If the channel is unavailable, they use ordinary chat. Manual file groups continue to use ordinary chat. If `invite` reports that the relay channel was not advertised, verify that the server is running the Krypt04Mcg relay plugin and reconnect. If it reports a missing certificate, import the invitee's verified certificate. The invitee must also pin the operator before an invitation can be displayed.

Relay submission has no delivery receipt. Wait for the members to see the update before sending. A client that missed an update may need to leave and be re-invited after the operator removes its stale leaf. Disconnect or restart clears local group state.

### Manual file exchange

Each client can hold one live group with up to eight MLS leaves. The file workflow is available without a relay. Choose one operator to authorize membership changes, make one change at a time and have all remaining members apply it before resuming chat. Files and the full SHA-256 printed by each export must be exchanged over a trusted channel. The hash binds the user's approval to an exact file. A hash received from an untrusted source supplies no identity assurance.

1. The operator runs `/k04m mls create`. The new member runs `/k04m mls keypackage`, then sends the resulting `keypackage.mls` and its verified SHA-256 to the operator.
2. KeyPackages generated by the mod expire after seven days. The operator puts that file in their account directory and runs `/k04m mls add <sha256>`. Send the generated `welcome.mls` and its hash to the new member, and the generated `commit.mls` and its hash to the existing members. The operator has already applied their own commit.
3. The new member copies in `welcome.mls` and runs `/k04m mls join <sha256>`. Each other member copies in `commit.mls` and runs `/k04m mls apply <sha256>`.
4. Send with `/k04m groupmsg <message>` or select **#mls** in the chat panel. The UI identifies the verified author by their leaf index, such as `#2`. Manual enrollment does not bind an MLS leaf to a Minecraft player name.
5. Use `/k04m mls status` to see the current epoch and occupied leaf indices. The operator can run `/k04m mls remove <leaf>` and distribute the resulting Commit. Remaining members apply it before sending more messages.

Disconnecting, restarting or running `/k04m mls leave` clears MLS state. Since the BC MLS API used here does not expose stable state serialization, recovering after a restart requires removing the stale leaf and generating a fresh KeyPackage and Welcome. If the operator loses their state, recreate the group. Membership files use standard MLS encoding. In-game enrollment uses the directed relay. Ordinary chat can carry MLS application messages when needed. The mod does not provide group discovery, an MLS delivery service, durable epoch state or automatic recovery.

## Configuration and transport

Direct OpenPGP chat uses the existing `krypt04mcg:chat_fragment` relay channel when the server advertises it to the client. A compatible relay plugin must forward the payload to an online recipient subscribed to that channel. When the channel is unavailable at enqueue time, the whole message uses ordinary chat. A relay failure during a batch does not retry it over public chat. The send HUD reports local submission; the relay does not acknowledge delivery. External Provider messages use ordinary chat. In-game MLS enrollment and eligible group messages use the same relay channel with larger fragments.


Optional Cloth Config exposes a v2 settings screen for selecting the post-quantum / post-quantum hybrid OpenPGP profile and MLS cipher suite, as well as transport and UI options. Its obfuscation-key field accepts 64 hex digits for 32 bytes of key material. Use the same obfuscation key on every participating client. Empty selects the published built-in key. Use an independently generated random key if you choose a custom key. The field is stored in local configuration, so handle that file accordingly.

Built-in chat commands accept at most 4,096 UTF-8 bytes. The local signature and recipient KEM can reduce the available space for direct messages. The transport accepts up to 12 KiB including the outer envelope. Ordinary chat sends one fragment every 1.05 seconds. Custom Payload submits the bounded batch without an inter-fragment delay once it reaches the front of the queue. Server relay quotas still apply. The transport caps outgoing work, first-fragment lifetime, and simultaneous reassemblies per sender and globally. Reassembly is source-bound. Plain chat remains visible and matching a fragment's shape is insufficient to invoke a Provider.

## Provider API

Call the API on the Minecraft client thread after the mod initializes. External programs can pass opaque protocol bytes through a small caller-owned integration such as another mod.

```java
var chat = Krypt04McgApi.client();
chat.register(16, (transportSender, message) -> externalProtocol.receive(message));
chat.send(16, externalProtocol.nextMessage());
```

Both clients agree on an ID from 16 through 255. The Minecraft sender is transport metadata. The external protocol owns authentication, confidentiality, acknowledgements and any IPC. The built-in Providers use IDs 1 and 2.

[Architecture and security review scope](architecture.md)

## Upgrade from 0.x

Install the v2 JAR on both clients. 0.x clients and the reverse-forward extension cannot decode v2 chat. The relay plugin can carry opaque v2 fragments on its existing unicast channel. Custom KEM keys, algorithm presets, peer pins, group/session state, cached messages and the old settings are left in their original location and are not read by v2. Create a fresh identity and verify contacts again. The new per-account files are under `config/krypt04mcg-v2/accounts/<account-id>/`. Conversation history is opt-in for direct chat. Group history is transient.

## Build

Use JDK 25 to run Gradle 9.8.0. Builds targeting Minecraft 1.x use a JDK 21 toolchain. This includes Minecraft 1.19.1 through 1.20.4, which normally run on Java 17. The current Krypt04Mcg core requires Java 21 for these builds. The first build needs the Minecraft, Fabric, NeoForge, Cloth Config and Mod Menu dependency repositories.

```sh
./gradlew build
./gradlew :fabric-26.4:build :neoforge-26.4:build
```

Client code shared by the two loaders lives in `common/src/main/java`. Loader-specific code and metadata live in `fabric/` and `neoforge/`. The root `src/` holds the protocol and transport core, shared resources and core tests. Stonecutter registers one build target per loader and Minecraft version from `gradle/minecraft/`. JARs include the Minecraft version in their names and go to `versions/<loader>-<minecraft>/build/libs/`.

The NeoForge 1.20.2, 1.20.3 and 1.20.5 targets use NeoGradle UserDev. The root wrapper runs Stonecutter first and starts the pinned UserDev build with JDK 21. Use the same target commands, such as `./gradlew :neoforge-1.20.2:build`.

Pushes and pull requests build and test the latest supported Minecraft release on Linux and Windows. To test every supported version on Linux, run `gh workflow run test.yml --ref v2 -f full_matrix=true`. The full matrix covers 29 Minecraft releases from 1.19.1 through 26.4. NeoForge targets start at 1.20.1 and the earlier targets use Fabric. See [HANDOFF.md](../HANDOFF.md) for the validated releases and work in progress.

For byte-for-byte comparison with release builds, use Temurin 25.0.5+8 and the checked-in Gradle wrapper. The shared Gradle script generates the third-party notices before packaging, and the release workflow signs the resulting JARs as detached files. CI compares the SHA-256 hashes of the release JARs from two separate checkouts of the same commit on Linux, with the Gradle build cache disabled.

For manual validation, launch the clients with `:fabric-26.4:runClient` and `:neoforge-26.4:runClient` in separate game directories, join a Minecraft 26.4 server, exchange test certificates and send in both directions. Repeat with matched and mismatched custom obfuscation keys, and with three MLS members across a removal. Verify that normal chat remains visible and a removed member cannot read messages sent in the new epoch.
