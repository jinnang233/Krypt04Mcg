package dev.krypt04mcg.socket;

import dev.krypt04mcg.api.Krypt04McgApi;

import java.io.IOException;

/** Owned by the Minecraft client thread. Registration survives reconnects. */
final class SocketSession {
    private static final System.Logger LOG = System.getLogger("Krypt04Mcg-socket-api");
    private LocalRelayBridge bridge;

    void joined() {
        String property = System.getProperty("krypt04mcg.localRelayProvider");
        if (property == null) return;
        try {
            if (bridge == null) {
                bridge = new LocalRelayBridge(Krypt04McgApi.client(), Integer.parseInt(property));
            }
            LOG.log(System.Logger.Level.INFO, "Local relay socket: " + bridge.open());
        } catch (IOException | RuntimeException | LinkageError failure) {
            LOG.log(System.Logger.Level.WARNING, "Cannot start local relay. Check core API, provider ID and POSIX support.", failure);
        }
    }

    void tick() {
        if (bridge == null) return;
        try {
            bridge.tick();
        } catch (IOException failure) {
            LOG.log(System.Logger.Level.WARNING, "Local relay stopped", failure);
            disconnected();
        }
    }

    void disconnected() {
        if (bridge == null) return;
        try {
            bridge.close();
        } catch (IOException failure) {
            LOG.log(System.Logger.Level.WARNING, "Could not clean up local relay", failure);
        }
    }
}
