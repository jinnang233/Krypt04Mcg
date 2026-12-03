# Krypt04Mcg 1.0.0-alpha

Krypt04Mcg is an experimental Fabric and NeoForge client mod for Minecraft 26.3 and Java 25. It carries signed OpenPGP messages and MLS group messages in Minecraft player chat. Players need the v2 mod and a server that delivers ordinary player chat without rewriting or dropping the message body. The mod uses vanilla chat and leaves incoming chat lines visible.

This release has not been independently audited. The server and players can observe ciphertext fragments, the in-game sender, their size, and their timing. The default obfuscation key is public. It hides protocol headers from casual inspection and supplies no evidence of who sent a message.

## Direct chat

OpenPGP uses RFC 9980 with v6 keys. The primary and signing keys use ML-DSA-65 + Ed25519, and the encryption subkey uses ML-KEM-768 + X25519. The mod sends AES-256-OCB in SEIPDv2 and requires hybrid recipient keys and valid hybrid signatures. Upgrading from the earlier v2 build requires exporting a new certificate and exchanging verified fingerprints again. The previous `secret.asc` file stays in place.

1. Run `/k04m key export`. The mod creates or reads your OpenPGP key and prints the fingerprint and path to `public.asc`. The separate `secret-pq.asc` file is managed by the mod's protected local storage.
2. Exchange `public.asc` files with your contact. Verify the full OpenPGP fingerprint through a trusted channel. Place the contact's public certificate in your account directory as `contact.asc`.
3. Run `/k04m key import <MinecraftName> <fingerprint>` for that contact. Both players need to pin the other's certificate. Importing again with a verified fingerprint replaces that player's pin.
4. Send with `/k04m tell <MinecraftName> <message>`, or press **K** and select a contact. The send notice and progress bar report local submission. The receiver checks the expected sender's pin, message integrity, a recent signature and its intended-recipient fingerprint before displaying the plaintext.

OpenPGP direct chat has no forward secrecy. Compromise of a long-term private key can expose previously recorded messages encrypted to that key. The replay cache is bounded and in memory. The signature freshness window still applies after restarting.

## Group chat

Groups use Bouncy Castle 1.87's draft MLS suite `0xF009`: X-Wing (ML-KEM-768 + X25519), ChaCha20-Poly1305, HKDF-SHA-384 and ML-DSA-44. The suite ID is a private-use placeholder from Bouncy Castle. Interoperability requires matching suite IDs and draft behavior. Recreate groups from previous builds and generate new enrollment files.

Each client can hold one live group with up to eight MLS leaves. Choose one operator to authorize membership changes, make one change at a time and have all remaining members apply it before resuming chat. Files and the full SHA-256 printed by each export must be exchanged over a trusted channel. The hash binds the user's approval to an exact file. A hash received from an untrusted source supplies no identity assurance.

1. The operator runs `/k04m mls create`. The new member runs `/k04m mls keypackage`, then sends the resulting `keypackage.mls` and its verified SHA-256 to the operator.
2. The operator puts that file in their account directory and runs `/k04m mls add <sha256>`. Send the generated `welcome.mls` and its hash to the new member, and the generated `commit.mls` and its hash to the existing members. The operator has already applied their own commit.
3. The new member copies in `welcome.mls` and runs `/k04m mls join <sha256>`. Each other member copies in `commit.mls` and runs `/k04m mls apply <sha256>`.
4. Send with `/k04m gtell <message>` or select **#mls** in the chat panel. The UI identifies messages as MLS group messages. Group authentication is handled by MLS and the UI makes no per-player identity claim.
5. Use `/k04m mls status` to see the current epoch and occupied leaf indices. The operator can run `/k04m mls remove <leaf>` and distribute the resulting Commit. Remaining members apply it before sending more messages.

Disconnecting, restarting or running `/k04m mls leave` clears MLS state. Since the BC MLS API used here does not expose stable state serialization, recovering after a restart requires removing the stale leaf and generating a fresh KeyPackage and Welcome. If the operator loses their state, recreate the group. Membership files use standard MLS encoding. Only application messages go over Minecraft chat. The mod does not provide group discovery, an MLS delivery service, durable epoch state or automatic recovery.

## Configuration and transport

Optional Cloth Config exposes a v2 settings screen. Its obfuscation-key field accepts 64 hex digits for 32 bytes of key material. Use the same key on every participating client. Empty selects the published built-in key. Use an independently generated random key if you choose a custom key. The field is stored in local configuration, so handle that file accordingly.

Messages are limited to 4,096 UTF-8 bytes for the built-in chat commands. The transport accepts up to 12 KiB including the outer envelope. It paces fragments to one every 1.05 seconds and caps outgoing work, first-fragment lifetime, and simultaneous reassemblies per sender and globally. Reassembly is source-bound. Plain chat remains visible and matching a fragment's shape is insufficient to invoke a Provider.

## Provider API

Call the API on the Minecraft client thread after the mod initializes. External programs can pass opaque protocol bytes through a small caller-owned integration such as another mod.

```java
var chat = Krypt04McgApi.client();
chat.register(16, (transportSender, message) -> externalProtocol.receive(message));
chat.send(16, externalProtocol.nextMessage());
```

Both clients agree on an ID from 16 through 255. The Minecraft sender is transport metadata. The external protocol owns authentication, confidentiality, acknowledgements and any IPC. The built-in Providers use IDs 1 and 2.

[Architecture and security review scope](docs/architecture.md)

## Upgrade from 0.x

Install the v2 JAR on both clients. 0.x peers, the existing relay plugin and the reverse-forward extension cannot participate in v2 chat. Custom KEM keys, algorithm presets, peer pins, group/session state, cached messages and the old settings are left in their original location and are not read by v2. Create a fresh identity and verify contacts again. The new per-account files are under `config/krypt04mcg-v2/accounts/<account-id>/`. Conversation history is opt-in for direct chat. Group history is transient.

## Build

Use JDK 25 and Gradle 9.8.0. The first build needs the Minecraft, Fabric, NeoForge, Cloth Config and Mod Menu dependency repositories.

```sh
./gradlew build
./gradlew -p neoforge build
```

For manual validation, run the Fabric and NeoForge clients in separate game directories, join a Minecraft 26.3 server, exchange test certificates and send in both directions. Repeat with matched and mismatched custom obfuscation keys, and with three MLS members across a removal. Verify that normal chat remains visible and a removed member cannot read messages sent in the new epoch.
