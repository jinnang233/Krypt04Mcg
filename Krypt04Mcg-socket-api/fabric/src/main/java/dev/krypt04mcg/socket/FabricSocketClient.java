package dev.krypt04mcg.socket;

import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.fabric.api.client.event.lifecycle.v1.ClientTickEvents;
import net.fabricmc.fabric.api.client.networking.v1.ClientPlayConnectionEvents;

public final class FabricSocketClient implements ClientModInitializer {
    @Override
    public void onInitializeClient() {
        var session = new SocketSession();
        ClientPlayConnectionEvents.JOIN.register((handler, sender, client) -> session.joined());
        ClientTickEvents.END_CLIENT_TICK.register(client -> session.tick());
        ClientPlayConnectionEvents.DISCONNECT.register((handler, client) -> session.disconnected());
    }
}
