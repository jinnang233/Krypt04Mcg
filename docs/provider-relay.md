# Directed external Providers

Both clients must support relay Providers, agree on an unused ID (16–255) and use matching
transport keys. The server must forward version 3 on `krypt04mcg:chat_fragment`.
Channel advertisement alone does not prove version support. Check compatibility before
sending, and arrange acknowledgements in your application.

## In a client mod

Run on the client thread after initialization. Pick one registration mode per ID.

```java
var chat = Krypt04McgApi.client();
chat.registerRelay(42, (sender, bytes) -> protocol.receive(bytes));
chat.sendRelay(42, "Bob", protocol.nextMessage());
```

Only version-3 relay messages reach this callback. The original `register` and `send`
remain available for ordinary chat. Neither method can reuse a relay-only ID.
Missing relay support, invalid names, invalid sizes and a full queue cause an exception.
Channel loss after enqueue can interrupt a batch. No public resend occurs.

| Route | Serialized bytes per message |
| --- | ---: |
| Ordinary chat | 1–12,255 |
| Directed v3 relay | 1–147,423 |

The limits subtract 33 bytes of framing from 12 KiB and 144 KiB respectively.
Measure the final signed/encrypted bytes including any application headers or armor.
For example, check each MLS Welcome and Commit separately before queueing.
There is no automatic splitting across protocol messages.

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
