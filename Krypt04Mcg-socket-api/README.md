# Krypt04Mcg-socket-api

Optional client mod for Minecraft 26.4 (Fabric or NeoForge). This standalone Gradle build
is independent of the core build. It only calls the public Krypt04Mcg Provider API.
Core does not include this mod and ignores the socket flag when installed alone.

## Build and install

Use JDK 25 and an absolute path to a Krypt04Mcg core JAR built with PR #18 including
`registerRelay`, `sendRelay` and `maxRelayMessageBytes()`. Older releases lack that API.
From this directory on Linux:

```sh
../gradlew -p . -PcoreJar=/absolute/path/to/core.jar :test :fabric:build :neoforge:build
```

Install the matching loader JAR from `fabric/build/libs/` or `neoforge/build/libs/`
alongside Krypt04Mcg and its normal dependencies. Only clients using IPC need this add-on.
The other peer may use the [in-process API](../docs/provider-relay.md).
Both peers must agree on an unused external ID (16–255), transport key and protocol.
The server must forward v3 chat fragments. Maximum application message size is
147,423 serialized bytes. No automatic fallback to public chat.

## From another process

On a system with Unix domain sockets and POSIX permissions, add
`-Dkrypt04mcg.localRelayProvider=42` to the Minecraft JVM arguments.
This reserves the ID in place of an in-game registration. Omit the flag to disable IPC.
On each join, copy the new path from the client log entry `Local relay socket`.
Each player uses their own local path. Disconnect closes the bridge.
Use a short local temporary directory if the OS limits socket path length.

The socket lives in a randomly named mode-0700 directory. Any process running as
your user can read and inject traffic for this ID. Enable it only on a trusted account.
There is no TCP listener or Windows bridge. The in-process API works independently.

Try the single-shot example with Java 21. On Bob's computer start the receiver first,
using a fresh output filename. On Alice's computer send a test file to Bob.

```sh
# Bob
java examples/RelayClient.java "$BOB_SOCKET" received.bin
# Alice
java examples/RelayClient.java "$ALICE_SOCKET" protected.bin Bob
```

Compare the files byte for byte, then reverse the roles. The receiver saves the first
message without verifying it. The sender ignores incoming messages while waiting for
queue status. For a GUI, keep one connection open, use a background I/O thread and
handle unsolicited inbound events while waiting for replies.

## Local wire format

All integers are big-endian. A frame contains a one-byte name length, a four-byte
payload length, the ASCII player name (`[A-Za-z0-9_]{1,16}`) and the raw protocol bytes.
Write one frame per send request with the recipient name. Keep the socket open for replies.

| First byte from mod | Following data | Meaning |
| --- | --- | --- |
| 0 | None | Queued locally |
| 1 | None | Request rejected |
| 2 | One frame | Incoming message with claimed sender name |

Statuses follow request order and can interleave with incoming messages.
The bridge serves one local connection at a time. Invalid lengths and output backlog
overflow (eight pending events) close it. Messages arriving without a connected reader
are discarded. Reconnects have no replay or delivery guarantees.

Unicast only controls routing. The server can observe, alter, redirect or drop traffic.
The default outer key is public. Authenticate the sender and intended recipient,
protect confidentiality and handle replay, ordering and delivery in your protocol.
Never treat a player name or local queue status as proof of identity or delivery.
