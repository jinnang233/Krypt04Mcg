# v2 chat architecture

Fabric and NeoForge each hand the original player chat body and transport sender to the same `ChatTransport`. `FragmentService` validates fixed-size wire fields. `FragmentReassembler` limits live assemblies to 32 overall and four per sender, expiring them two minutes after the first fragment. `FragmentSendQueue` bounds and paces sends and ties queued work to the current connection.

Before splitting, the transport seals an internal marker, Provider ID and the original protocol bytes with the JDK's AES-256-GCM implementation. Each envelope has a random 96-bit nonce and a 128-bit tag. The visible representation contains a random message ID, fragment index/count, and Base64URL text. It exposes framing and is recognizable as structured traffic. The built-in key is public. An attacker who knows it can generate valid envelopes for any Provider, so the transport accepts no peer identity or plaintext based on the outer tag.

`Krypt04McgApi.Provider` is a receive callback. Registered Providers send whole messages through `Krypt04McgApi.send`. Built-in OpenPGP and MLS are adapted in `OpenPgp` and `MlsChat`. `ChatSendService` ties the built-ins to the UI, files and history. Loader adapters use the vanilla player-chat APIs.

## Protocol boundaries

- OpenPGP uses bcpg 1.87's RFC 9980 v6 key generator and message processor. It requires ML-DSA-65 + Ed25519 for certification and signatures, and ML-KEM-768 + X25519 for encryption. Outgoing messages use AES-256-OCB (SEIPDv2). The mod pins a contact's certificate to a player name and validates a signature over the plaintext with a signed intended-recipient fingerprint. Authentication still requires correctly comparing fingerprints out of band. Plaintext size is bounded and nothing is displayed until message integrity and signature processing complete. A five-minute signature window and a bounded cache of verified signature digests reduce replay. OpenPGP offers no forward secrecy in this workflow.
- Group state stays inside bcmls's RFC 9420 Group. The mod handles local admission of SHA-256-confirmed KeyPackage, Welcome and Commit files and transports MLS PrivateMessage application data unchanged. BC 1.87 uses private-use draft code point `0xF009` for X-Wing, ChaCha20-Poly1305, HKDF-SHA-384 and ML-DSA-44. State is live only. If peers miss a membership transition, stop sending and re-invite them or recreate the group.
- Local OpenPGP secrets reuse the existing SensitiveFileStore and filesystem protections. Direct conversation history can be persisted through the same store. This does not protect secrets from a process already running as the same local user.

## Review before broader use

Review the BC parser and client-thread CPU exposure for attacker-controlled input, signature and fingerprint handling, replay and nonce limits, MLS membership approval and failure recovery, and protected storage on each supported OS. Verify both loader distributions with their embedded signed dependencies and test real server behavior, including chat decoration, rate limiting, and cross-loader delivery. External Providers are responsible for their own input validation and security. This release has no independent security audit.
