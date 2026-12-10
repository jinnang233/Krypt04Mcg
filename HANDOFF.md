# v2 handoff

Work is on branch `v2`. Commit completed changes and push them to `origin/v2` as requested. Other repositories are outside this change.

## Scope and decisions

Version `1.0.0-alpha` removes custom KEM packets, handshake and session state, algorithm presets, and the v0.x group, relay, file transfer and socket paths. Use standard protocol bytes, vanilla Minecraft chat and a small Provider callback. Do not add legacy compatibility, automatic MLS group coordination or a custom MLS state format.

`ChatTransport`, `FragmentService`, `FragmentReassembler` and `FragmentSendQueue` implement the bounded common transport. AES-GCM hides the header with a configurable key. The built-in key is public. `Krypt04McgApi` accepts opaque external Provider data. `OpenPgp` uses bcpg, local fingerprint pins, intended-recipient signatures, and the existing protected file store. `MlsChat` delegates group state to bcmls. It accepts operator-approved standard control files and carries PrivateMessage application bytes over chat. Rejoin with a fresh KeyPackage and Welcome after state loss. `ChatSendService` and the loader-specific entry points connect these pieces to the existing chat panel, commands and outgoing progress HUD. The signed update checker remains in place.

## Client source layout

Both loaders compile the Minecraft client code in `common/src/main/java`, including chat callbacks and lifecycle, command definitions, the HUD and chat screen, and optional Cloth Config integration. Loader-specific registrations and relay channel checks live in `fabric/src/client/java` and `neoforge/src/main/java`. The Fabric manifest moved to `fabric/src/main/resources`. Root `src/` still holds the core, shared resources and core tests. The root Gradle wrapper builds every loader and game version. Individual targets use paths such as `:fabric-26.4:build` and write their artifacts under `versions/<loader>-<minecraft>/build/libs/`.

## Stonecutter migration

The baseline before this change is `0a89b04` (`v1.0.0-alpha.5`), already on Minecraft 26.4. Stonecutter 0.10.1 registers the Fabric and NeoForge targets in the root build from `gradle/minecraft/`. Loader scripts use the original source directories. Only client paths are available to Stonecutter preprocessing. Core sources, resources, tests, Bouncy Castle artifacts and package names stay where they were. Build both with `./gradlew build`. The new Linux CI compares the JARs against a clean checkout per target. Releases still use 26.4 for the existing signed update metadata format.

The GitHub Tests run for `15dca8d` passed 26.4 Fabric and NeoForge builds and tests on Linux and Windows and verified the JARs on Linux. The Linux startup check was added in `a6e7727`. The local core suite passed all 56 tests. The cloud proxy blocked full local builds at Fabric Maven. A standalone Gradle check using Stonecutter 0.10.1 confirmed the shared source paths, the generated source of inactive targets, and the 26.3 and 26.4 rendering conditions.

Minecraft 26.2 restores the key mapping constants from before `d1d75df` using two loader-local conditions. Minecraft 26.3 uses the original rendering callbacks from `a0ca3a9`. The shared chat screen and two HUD registrations hold the five conditional API differences. Check build, tests, JAR reproducibility and the startup check for each loader and game version in GitHub Actions. Actual cross-version encrypted traffic still needs a server or compatible bridge that accepts both Minecraft client versions and forwards chat or the original relay payloads unchanged.

Minecraft 26.1.2 adapts the chat HUD, screen opening and hidden GUI state using the earlier GUI entry points. Its Fabric target passed the Linux and Windows builds and the Linux startup check in run [48372610584](https://github.com/jinnang233/Krypt04Mcg/actions/runs/48372610584). Both 26.2 loaders also passed these checks. The 26.1.2 NeoForge main sources compiled, but its test classpath pinned Gson 2.14.0 against Minecraft's strict 2.13.2 requirement. The redundant test dependency was removed so the tests use the game's Gson version. The 26.1.2 and 26.2 loader builds, tests, reproducibility checks and startup passed on Linux in run [48374695602](https://github.com/jinnang233/Krypt04Mcg/actions/runs/48374695602).

The 26.3 and 26.4 loader builds and Linux JAR checks passed. Mesa allowed both 26.3 loaders and Fabric 26.4 to pass the Linux startup check. The 26.4 NeoForge launch reached RenderPearl's graphics initialization, where it rejected the CI CPU device and could not create an Xvfb OpenGL visual. The software-device retry was stopped at the user's request to consolidate CI runs.

## Full version matrix

The current request is to register all stable Minecraft releases from 1.19.1 to 26.4, run the entire build and test matrix once, then address the reported failures together. Avoid per-version pushes and reruns. Do not alter root `src/`, the encryption implementation, or the wire protocol. There are 29 Fabric targets and 24 NeoForge targets, including the legacy 1.20.1 NeoForge build. Minecraft releases and NeoForge coordinates were checked against the PrismLauncher metadata mirror. Fabric API coordinates came from upstream tags. Legacy optional Cloth Config and Mod Menu coordinates still need verification in CI.

Fabric 1.x uses the remapping Loom plugin and Mojang mappings. Both loaders use Java 21 for 1.x targets and Java 25 for the 26.x series. Java 17 rejects collection calls in `OpenPgp`, `ChatTransport`, and `ChatConversationStore`. The first consolidated run tests each target separately within four Linux jobs and builds the latest version on Windows. This keeps a Gradle configuration failure in one target from hiding the results of the others. Use the per-job build summary and annotations to group failures, then validate the fixes in a single follow-up run. The previous Linux client smoke checks remain reproducible via the per-target `runClient` commands. Real cross-version encrypted traffic has not been tested.

The first consolidated workflow for `90785bc` is [48378672604](https://github.com/jinnang233/Krypt04Mcg/actions/runs/48378672604). The user's uploaded `logs_130783385696.zip` contains all five jobs and matches that commit. Linux passed 12 of 53 targets, covering both loaders for all six 26.x versions. Windows passed both 26.4 targets. The 26.4 Linux JAR reproducibility check passed. The 41 Linux failures were all on 1.x. Fabric 1.19.3 could not resolve Cloth Config 9.1.111. Fabric 1.20.4 could not resolve a transitive Mod Menu dependency. NeoForge 1.20.1 needed the full Maven version `1.20.1-47.1.106`. NeoForge 1.20.2, 1.20.3 and 1.20.5 do not expose the `neoforge-moddev-bundle` capability requested by the configured ModDevGradle build. The other failures were client Java compilation errors.

The consolidated compatibility patch adapts GUI drawing and input, chat feedback and clicks, Fabric command and key-binding names, the Fabric pre-1.20.5 raw payload API, and historical NeoForge registration APIs. The 1.19.1/1.19.2 Fabric message hooks preserve vanilla's trust and filtering checks before passing player messages to the existing transport. The two payload records still use the same channel IDs, bounded UTF strings and VarInt order. Root `src/`, encryption, and signed release metadata are outside this patch. The three missing NeoForge bundle variants are still unresolved and remain in the matrix.

Local validation regenerated all 53 Stonecutter targets in an isolated Gradle fixture and parsed the resulting Java source with the intended Java language level. All 56 core tests passed. The workspace's Fabric Maven proxy still blocks full local Gradle builds. The compatibility patch was pushed as `4aaa0be`. The single consolidated follow-up is [48461861359](https://github.com/jinnang233/Krypt04Mcg/actions/runs/48461861359). The run finished with 48 of 53 Linux targets passing, both 26.4 Windows targets passing, and the latest Linux JAR reproducibility check passing. The later uploaded `logs_131007221169.zip` confirms the same commit and all five job results. The only five failures reported were the Fabric 1.19.1 and 1.19.2 tests and the three known NeoForge bundle resolution failures (1.20.2, 1.20.3 and 1.20.5). Language Check and Semgrep passed for this commit. In a local Gradle fixture, the Fabric 1.19.1 and 1.19.2 manifests included the legacy chat mixin while 26.4 omitted it. Use the existing follow-up run for real build results. Do not rerun individual targets. Live client startup, encrypted transport and the three unavailable NeoForge bundles remain open.

Minecraft 1.19.1 and 1.19.2 include Gson 2.8.9. A local reproduction with that Gson found five existing conversation-history tests failing during record deserialization. The local fix adds a deserializer for `ChatConversationStore.Entry`, with the existing serialization, JSON shape, and encrypted file handling preserved. The whole 56-test core suite then passed both with Gson 2.8.9 and with the current Gson. This is the only root `src/` source change, since an older Gson implementation also runs in the installed game. The locally validated Gson fix is pushed with `[skip ci]` so it does not start another matrix run. The remaining NeoForge versions require a separately verified build path or a support-scope decision before the next consolidated verification.

Signed release metadata and VirusTotal select the two runtime JARs for the newest Minecraft target. The release workflow still packages and signs JARs for every target. The broad matrix must pass before creating a release.

## Reproducible JARs

Gradle generates UTF-8/LF third-party notices for both loaders before packaging. Release CI copies the Gradle JARs and checks their embedded notices against the standalone notice. Tests and release CI use the wrapper and pin Temurin 25.0.5+8. The Linux Tests job compares release JARs from the original checkout and a clean archived checkout. Check that job for full loader results. Local dependency resolution for Fabric and NeoForge still requires access to their Maven repositories. Transitive dependency lockfiles and verification metadata are pending.

## Readability cleanup

The shared chat screen reuses the input and history layout coordinates. Wrapped history lines keep the color of their message direction. The client message class drops an unused translation wrapper and the conversation store keeps comments about persistence and failure handling. All 53 core tests and an isolated wrap check passed. The Tests workflow for `f90b8bb` passed the Fabric and NeoForge builds on Ubuntu and Windows. Check history rendering and scrolling in the game client.

`ChatTransport` now names the chat, relay and large relay receive paths. The receive limit and Provider eligibility stay tied to the path. All 53 core tests passed, including the updated check that direct messages go through the normal relay and are rejected on the large relay path.

`OpenPgpKeys` owns local keys and pinned certificates. `ChatText` holds the same UTF-8 and character rules for OpenPGP and MLS. `OpenPgp` still handles encryption, signature checks and replay. All 53 core tests passed after the extraction.

Cloth Config validates the two protocol selections and decodes the transport key before copying settings into the live config. The save callback passes the decoded key to the chat service. The core suite now passes 54 tests, including a reload check that keeps the group and its history on a transport-key change and clears them when the MLS suite changes. Check the branch's Tests workflow for the combined changes. Verify wrapping and saving settings in a live client.

## Relay certificate sharing

Fabric and NeoForge register `PublicKeyPayload` on `krypt04mcg:public_key` using the relay's existing version-1 outer codec. `KeyShares` reuses v2 fragment framing with a separate certificate reassembler. The explicit share command sends the public certificate to one player. The accept command requires the full fingerprint and an explicit `replace` suffix for an existing pin. Offers expire after two minutes and are cleared on disconnect or config save. Certificate policy still requires matching OpenPGP profiles. The server plugin source is unchanged.

The core suite passes 56 tests, including an in-memory relay flow with real OpenPGP certificates, wrong fingerprint rejection, explicit replacement, expiry and clearing pending offers. Use the Tests workflow for loader builds. On a live relay server, test between Fabric and NeoForge clients in both directions and confirm that copying the fingerprint and suggesting the accept command work in chat.

## Hybrid algorithms

Both builds use Bouncy Castle 1.87. OpenPGP uses RFC 9980 v6 composite certificates, ML-KEM-768 + X25519, ML-DSA-65 + Ed25519, and AES-256-OCB for outgoing data. The previous alpha's classical local secret is left at its original path. Re-export the new certificate and repin contacts.

MLS uses bcmls's draft private-use suite `0xF009` (X-Wing, ChaCha20-Poly1305, HKDF-SHA-384 and ML-DSA-44). The leaf advertises that suite using the bcmls codec. Recreate groups and enrollment files from the previous alpha. The crypto review tightened OpenPGP input to v6 hybrid recipient packets and AES-256-OCB. MLS uses 48-byte commit leaf secrets, locally issued seven-day KeyPackages, and checks the group ID before handing private messages to bcmls. Shared verification covers 37 JUnit tests, including BC lightweight/JCA backend exchange, rejection of mixed recipients and AES-128, classical Welcome rejection, isolation between groups at the same epoch, and MLS add/remove/rejoin and eight-member enrollment. Independent cross-implementation hybrid testing and actual Minecraft transport remain pending.

## Fabric library packaging

Fabric embeds the four BC artifacts byte-for-byte as resources and adds the extracted JARs to the class path at prelaunch. This restores the loading path introduced by `50de357` and keeps those signed JARs outside Loom Jar-in-Jar processing. Gradle unit tests use the ordinary test class path. NeoForge continues to use its own JarJar mechanism.

## Chat experience repair

The first repair batch restores receive HUD progress using the existing reassembler and tracker, adds a separate receive toggle, and reuses the MLS export callback for copyable OpenPGP fingerprints. “Reassembled” describes transport completion before provider authentication. Shared Java tests pass (44), including duplicate fragments, sender isolation and receive expiry. Fabric still stops at Loom 1.19.2 resolution and NeoForge receives HTTP 403 for NeoForm Runtime 2.0.31. Verify both HUDs and clipboard behavior in real clients before marking the batch accepted.

The second chat batch records the last 160 submitted chat fragments per connection for two minutes. Local echoes must match a submitted fragment. The subsequent receive fix hides every incoming line that passes strict fragment parsing. This restores complete ciphertext suppression, with the tradeoff that an ordinary line deliberately matching the full wire format can be hidden. Provider authentication still happens after reassembly. ChatSendService now emits translated queued, import, MLS status and failure notices. The language CI script and argument checks pass for all 24 locales. Loader builds hit the same dependency blockers. In-game chat display remains unverified.

## Custom Payload repair

Direct OpenPGP chat now selects the existing unicast `krypt04mcg:chat_fragment` channel when the connection advertises it. Both loader adapters share `common/src/main/java/dev/krypt04mcg/protocol/ChatFragmentPayload.java`. The peer + fragment + VarInt version layout matches the existing relay source. Version 2 carries v2 fragments and is checked by the receivers. The plugin repository was not edited. One route is chosen per batch, with vanilla chat selected only when the channel is absent at enqueue. Custom Payload can submit a whole bounded batch in one client tick once it reaches the front of the FIFO. Only ordinary chat consumes the 1.05-second cooldown. Queue size, wire limits, deadlines and server relay quotas still apply. MLS and external Provider traffic keep the ordinary chat route.

All 45 shared tests passed, including route selection, reassembly and loss of relay mid-batch. Both loader builds still stop on dependency resolution before compiling these adapters. Actual Vanilla fallback, relay negotiation, and cross-loader delivery are pending. Validate each with two clients and a third non-recipient on the relay server. Start in-game MLS enrollment only after validating the transport. Any future relay plugin changes belong on that repository's own `v2` branch.

## In-game MLS enrollment

The remote `checkpoint/pre-mls-invite` tag contains the same tree as `63ab3ba` and uses a dedicated snapshot commit marked `[skip ci]`. The Actions run query for the tagged commit returned no runs.

The operator creates a group and invites a mutually pinned OpenPGP contact. The invitee explicitly accepts. `MlsInvites` uses one pending invitation per direction, five-minute IDs and OpenPGP recipient binding to exchange standard KeyPackage, Welcome and Commit bytes. Only the operator accepted at join can deliver automatic Commits. The old file workflow remains available for manually managed groups. Ordinary public chat cannot carry enrollment. First contact fits legacy version-2 relay fragments. Later control messages use larger bounded version-3 fragments on the same relay channel. The existing plugin source accepts the format and was not edited.

47 shared tests pass, including a three-client simulated relay test with real OpenPGP and MLS, unpinned inviter rejection, explicit acceptance, unauthorized member Commit rejection and removal. Language CI passes for all 24 locales. Fabric Loom 1.19.2 remains unresolved. NeoForge's NeoForm Runtime download still returns HTTP 403. The loader events, clickable invitation, live relay and real cross-loader game are unverified. On a working build environment, start with two clients, then add a third and remove a member. Simulate a missed Commit before planning recovery. Relay submission has no delivery receipt. Restart and disconnect still clear the MLS state. Authenticated display names and durable state remain separate work.

## MLS application messages over Custom Payload

The game-invitation flow now places a Minecraft routing name in each MLS Basic Credential. The operator verifies the invitee's credential against the pinned OpenPGP sender before admission. The sender encrypts each group message once with MLS and queues the same ciphertext for each other member on the existing relay. A removal updates the routing list with the MLS tree. Manual file groups and connections without relay use ordinary chat. All game-invitation participants need this version and a freshly enrolled group. No relay plugin change was needed. Routing names in managed groups can be displayed after identifying the verified sender leaf.

The shared simulated relay test covers operator and member sends, removal from the send list and ordinary-chat fallback. The loader builds still stop at Fabric Loom and NeoForm Runtime resolution, so in-game verification remains pending.

## MLS sender attribution

`MlsChat.decryptMessage` releases the body and sender only after the stock bcmls 1.87 `Group.unprotect` succeeds. The library omits the leaf from its result. The mod uses its public SenderData key derivation, AEAD and codec on the same PrivateMessage to read the leaf without a second ratchet step. There is no patched dependency or upstream submission. Game-invitation groups use the admitted leaf's player name. Manual groups display a leaf number. Chat feedback and transient group history share the same verified label.

The shared test suite covers a relay name that differs from the MLS author, an authenticated-data name claim, replay rejection, reused leaf indices across epochs and manual-group index display. Live game rendering remains to be checked.

## Historical validation before Stonecutter

Both Gradle builds were attempted. Fabric stops before compilation while resolving Fabric Loom 1.19.2. NeoForge stops at `createMinecraftArtifacts` resolving `neoform-runtime:2.0.31`. The cloud proxy returned HTTP 403 for the relevant dependency hosts. Loader compilation, dependency embedding, the NeoForge-specific Cloth Config test, Windows storage and real cross-loader Minecraft traffic are unverified. The environment onboarding draft already includes the necessary additional domains. No production-readiness or audit claim is made.

For current build commands and pending work, see the Stonecutter migration above. For live transport, follow the two-client procedure in README and review the security boundaries in `docs/architecture.md`. The shared tests here were run directly with `javac` and JUnit ConsoleLauncher against Maven Central copies of BC 1.87, Gson, JNA/JNA Platform and SLF4J, without substituting Minecraft dependencies.
