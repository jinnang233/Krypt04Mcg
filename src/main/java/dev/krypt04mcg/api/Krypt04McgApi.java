package dev.krypt04mcg.api;

import dev.krypt04mcg.chat.ChatTransport;

import java.util.Objects;

/** Access from the Minecraft client thread. A Provider receives untrusted protocol bytes. */
public final class Krypt04McgApi {
    private static Krypt04McgApi active;
    private final Sender sender;
    private final RelaySender relay;
    private final boolean[] relayOnly = new boolean[256];
    private final Provider[] providers = new Provider[256];

    public Krypt04McgApi(Sender sender, Provider openPgp, Provider mls) {
        this(sender, openPgp, mls, (id, recipient, message) -> {
            throw new IllegalStateException("No relay configured");
        });
    }

    public Krypt04McgApi(Sender sender, Provider openPgp, Provider mls, RelaySender relay) {
        this.relay = Objects.requireNonNull(relay);
        this.sender = Objects.requireNonNull(sender);
        providers[1] = Objects.requireNonNull(openPgp);
        providers[2] = Objects.requireNonNull(mls);
    }

    /** Maximum serialized protocol bytes per ordinary message. */
    public static int maxMessageBytes() {
        return ChatTransport.MAX_MESSAGE_BYTES;
    }

    /** Maximum serialized protocol bytes per directed v3 message. */
    public static int maxRelayMessageBytes() {
        return ChatTransport.MAX_RELAY_MESSAGE_BYTES;
    }

    public static void initialize(Krypt04McgApi api) {
        active = Objects.requireNonNull(api);
    }

    public static Krypt04McgApi client() {
        return Objects.requireNonNull(active, "Krypt04Mcg client is not initialized");
    }

    /** External providers agree on an ID in 16..255. Registration lasts until client exit. */
    public void register(int id, Provider provider) {
        if (id < 16 || id > 255 || providers[id] != null) {
            throw new IllegalArgumentException("Unavailable external provider ID");
        }
        providers[id] = Objects.requireNonNull(provider);
    }

    /** Reserve an external ID exclusively for version-3 unicast. Never accepts public chat. */
    public void registerRelay(int id, Provider provider) {
        register(id, provider);
        relayOnly[id] = true;
    }

    /** Queue a directed protocol message. No fallback to public chat or delivery guarantee. */
    public void sendRelay(int id, String recipient, byte[] message) throws Exception {
        if (id < 16 || id > 255 || !relayOnly[id]) {
            throw new IllegalArgumentException("Unknown relay provider ID");
        }
        relay.send(id, recipient, message);
    }

    /** Queues a complete protocol message for Minecraft chat. Delivery is asynchronous. */
    public void send(int id, byte[] message) throws Exception {
        if (id < 1 || id > 255 || providers[id] == null || relayOnly[id]) {
            throw new IllegalArgumentException("Unknown provider ID");
        }
        sender.send(id, message);
    }

    public void receive(int id, String transportSender, byte[] message) throws Exception {
        Provider provider = providers[id];
        if (provider != null && !relayOnly[id]) provider.receive(transportSender, message);
    }

    public void receiveRelay(int id, String transportSender, byte[] message) throws Exception {
        if (id >= 16 && id <= 255 && relayOnly[id]) {
            providers[id].receive(transportSender, message);
        }
    }

    @FunctionalInterface
    public interface RelaySender {
        void send(int provider, String recipient, byte[] message) throws Exception;
    }

    @FunctionalInterface
    public interface Provider {
        void receive(String transportSender, byte[] message) throws Exception;
    }

    @FunctionalInterface
    public interface Sender {
        void send(int provider, byte[] message) throws Exception;
    }
}
