package dev.krypt04mcg.api;

import java.util.Objects;

/** Access from the Minecraft client thread. A Provider receives untrusted protocol bytes. */
public final class Krypt04McgApi {
    private static Krypt04McgApi active;
    private final Sender sender;
    private final Provider[] providers = new Provider[256];

    public Krypt04McgApi(Sender sender, Provider openPgp, Provider mls) {
        this.sender = Objects.requireNonNull(sender);
        providers[1] = Objects.requireNonNull(openPgp);
        providers[2] = Objects.requireNonNull(mls);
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

    /** Queues a complete protocol message for Minecraft chat. Delivery is asynchronous. */
    public void send(int id, byte[] message) throws Exception {
        if (id < 1 || id > 255 || providers[id] == null) {
            throw new IllegalArgumentException("Unknown provider ID");
        }
        sender.send(id, message);
    }

    public void receive(int id, String transportSender, byte[] message) throws Exception {
        Provider provider = providers[id];
        if (provider != null) provider.receive(transportSender, message);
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
