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

Use `Krypt04McgApi.maxMessageBytes()` and `Krypt04McgApi.maxRelayMessageBytes()` for the current limits.
The optional [Krypt04Mcg-socket-api](../Krypt04Mcg-socket-api/README.md) client mod
implements local IPC using this public API. Core never opens a local socket.

Unicast only controls routing. The server can observe, alter, redirect or drop traffic.
The default outer key is public. Authenticate the sender and intended recipient,
protect confidentiality and handle replay, ordering and delivery in your protocol.
Never treat a player name or local queue status as proof of identity or delivery.
