package dev.krypt04mcg.socket;

import net.neoforged.api.distmarker.Dist;
import net.neoforged.fml.common.Mod;
import net.neoforged.neoforge.client.event.ClientPlayerNetworkEvent;
import net.neoforged.neoforge.client.event.ClientTickEvent;
import net.neoforged.neoforge.common.NeoForge;

@Mod(value = "krypt04mcg_socket_api", dist = Dist.CLIENT)
public final class NeoForgeSocketClient {
    public NeoForgeSocketClient() {
        var session = new SocketSession();
        NeoForge.EVENT_BUS.addListener((ClientPlayerNetworkEvent.LoggingIn event) -> session.joined());
        NeoForge.EVENT_BUS.addListener((ClientTickEvent.Post event) -> session.tick());
        NeoForge.EVENT_BUS.addListener((ClientPlayerNetworkEvent.LoggingOut event) -> session.disconnected());
    }
}
