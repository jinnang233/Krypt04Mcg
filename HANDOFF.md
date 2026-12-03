# v2 handoff

Work is on local branch `v2`, based on remote `v2` at `c23da89511e9f43c1079a4dc10181df893374ba1`. The task asks for a local commit. Other repositories are outside this change.

## Scope and decisions

Version `1.0.0-alpha` removes custom KEM packets, handshake and session state, algorithm presets, and the v0.x group, relay, file transfer and socket paths. Use standard protocol bytes, vanilla Minecraft chat and a small Provider callback. Do not add legacy compatibility, automatic MLS group coordination or a custom MLS state format.

`ChatTransport`, `FragmentService`, `FragmentReassembler` and `FragmentSendQueue` implement the bounded common transport. AES-GCM hides the header with a configurable key. The built-in key is public. `Krypt04McgApi` accepts opaque external Provider data. `OpenPgp` uses bcpg, local fingerprint pins, intended-recipient signatures, and the existing protected file store. `MlsChat` delegates group state to bcmls. It accepts operator-approved standard control files and carries PrivateMessage application bytes over chat. Rejoin with a fresh KeyPackage and Welcome after state loss. `ChatSendService` and the loader-specific entry points connect these pieces to the existing chat panel, commands and outgoing progress HUD. The signed update checker remains in place.

## Verified

- JDK 25 compiled all shared sources plus shared tests. JUnit Platform 6.1.3 ran 32 tests successfully, including OpenPGP authentication and tamper rejection, key persistence, transport limits and Provider dispatch, and MLS member add/remove/rejoin.
- A separate GnuPG 2.4.7 check decrypted and verified a mod-generated message using test RSA certificates. The reverse GnuPG sample lacked the signed intended-recipient fingerprint and was rejected. Default BC-generated keys and AEAD messages were exercised by the BC integration tests.
- Three external MLS Working Group vectors round-tripped in bcmls (KeyPackage, Welcome and PrivateMessage), including successful KeyPackage signature verification. Source is `mlswg/mls-implementations` commit `66e31c515528f7e69c4ad440fcedb733f4b0bf33`, `test-vectors/messages.json`, first entry. This checks wire decoding, not a complete group with another implementation.
- All 24 locale files have the same keys. Local documentation links and `git diff --check` pass.

## Pending

Both Gradle builds were attempted. Fabric stops before compilation while resolving Fabric Loom 1.19.2. NeoForge stops at `createMinecraftArtifacts` resolving `neoform-runtime:2.0.31`. The cloud proxy returned HTTP 403 for the relevant dependency hosts. Loader compilation, dependency embedding, the NeoForge-specific Cloth Config test, Windows storage and real cross-loader Minecraft traffic are unverified. The environment onboarding draft already includes the necessary additional domains. No production-readiness or audit claim is made.

Start by checking `git status` and the current source. Once the network settings are applied, run `./gradlew build` and `./gradlew -p neoforge build` with JDK 25, inspect the JAR contents and run the two-client procedure in README. Then review the security boundaries in `docs/architecture.md`. The shared tests here were run directly with `javac` and JUnit ConsoleLauncher against Maven Central copies of BC 1.86, Gson, JNA/JNA Platform and SLF4J, without substituting Minecraft dependencies.
