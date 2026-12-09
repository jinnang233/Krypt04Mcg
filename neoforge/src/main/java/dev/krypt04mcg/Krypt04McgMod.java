package dev.krypt04mcg;

import dev.krypt04mcg.command.CommandRegistrar;
import dev.krypt04mcg.config.OptionalClothConfig;
import dev.krypt04mcg.input.Krypt04McgKeyBindings;
import dev.krypt04mcg.protocol.ChatFragmentPayload;
import dev.krypt04mcg.protocol.PublicKeyPayload;
import dev.krypt04mcg.update.UpdateChecker;
import net.minecraft.client.Minecraft;
import net.minecraft.resources.Identifier;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.ModContainer;
import net.neoforged.fml.ModList;
import net.neoforged.fml.common.Mod;
import net.neoforged.neoforge.client.event.ClientChatReceivedEvent;
import net.neoforged.neoforge.client.event.ClientPlayerNetworkEvent;
import net.neoforged.neoforge.client.event.ClientTickEvent;
import net.neoforged.neoforge.client.event.RegisterGuiLayersEvent;
import net.neoforged.neoforge.client.gui.IConfigScreenFactory;
import net.neoforged.neoforge.client.network.ClientPacketDistributor;
import net.neoforged.neoforge.client.network.event.RegisterClientPayloadHandlersEvent;
import net.neoforged.neoforge.common.NeoForge;
import net.neoforged.neoforge.network.event.RegisterPayloadHandlersEvent;
import net.neoforged.neoforge.network.registration.NetworkRegistry;

import java.util.Objects;

@Mod(value = Krypt04McgMod.MOD_ID, dist = Dist.CLIENT)
public final class Krypt04McgMod {
    public static final String MOD_ID = Krypt04McgClient.MOD_ID;
    static final String CLOTH_CONFIG_MOD_ID = "cloth_config";
    private final Krypt04McgClient chatClient = new Krypt04McgClient();

    public Krypt04McgMod(IEventBus modBus, ModContainer container) {
        modBus.addListener((RegisterPayloadHandlersEvent event) -> {
            var registrar = event.registrar("1").optional();
            registrar.playBidirectional(ChatFragmentPayload.TYPE, ChatFragmentPayload.CODEC, (payload, context) -> {});
            registrar.playBidirectional(PublicKeyPayload.TYPE, PublicKeyPayload.CODEC, (payload, context) -> {});
        });
        modBus.addListener((RegisterClientPayloadHandlersEvent event) -> {
            event.register(ChatFragmentPayload.TYPE, (payload, context) ->
                    context.enqueueWork(() -> chatClient.receivePayload(payload)));
            event.register(PublicKeyPayload.TYPE, (payload, context) ->
                    context.enqueueWork(() -> chatClient.receivePayload(payload)));
        });
        modBus.addListener((RegisterGuiLayersEvent event) -> event.registerAboveAll(
                Identifier.fromNamespaceAndPath(MOD_ID, "transfer_progress"),
                //? if <26.4 {
                /*(graphics, delta) -> chatClient.renderProgress(graphics)));
                *///?} else
                chatClient::renderProgress));
        container.registerExtensionPoint(IConfigScreenFactory.class, (client, parent) ->
                OptionalClothConfig.configScreenFactory(hasClothConfig()).apply(parent));
        Krypt04McgKeyBindings.register(chatClient::openChatScreen, modBus);
        CommandRegistrar.register(chatClient::chat, chatClient::openChatScreen);
        NeoForge.EVENT_BUS.addListener((ClientTickEvent.Post event) -> tick());
        NeoForge.EVENT_BUS.addListener((ClientPlayerNetworkEvent.LoggingIn event) ->
                chatClient.joined(Minecraft.getInstance(), () -> container.getModInfo().getVersion().toString(),
                        UpdateChecker.Loader.NEOFORGE));
        NeoForge.EVENT_BUS.addListener((ClientPlayerNetworkEvent.LoggingOut event) -> chatClient.disconnect());
        NeoForge.EVENT_BUS.addListener((ClientChatReceivedEvent.Player event) -> receivePlayerChat(event));
        NeoForge.EVENT_BUS.addListener((ClientChatReceivedEvent.System event) -> {
            if (chatClient.receiveSystemChat(event.getMessage(), event.isOverlay())) event.setCanceled(true);
        });
    }

    private void tick() {
        if (!chatClient.hasLoadedConfig()) {
            var client = Minecraft.getInstance();
            chatClient.initialize(client, client.gameDirectory.toPath().resolve("config").resolve("krypt04mcg-v2"),
                    hasClothConfig(), type -> {
                        var connection = client.getConnection();
                        return connection != null && NetworkRegistry.hasChannel(connection, type.id());
                    }, ClientPacketDistributor::sendToServer);
        }
        chatClient.tick();
    }

    private void receivePlayerChat(ClientChatReceivedEvent.Player event) {
        var client = Minecraft.getInstance();
        var connection = client.getConnection();
        if (chatClient.chat() == null || connection == null) return;

        var sender = connection.getPlayerInfo(event.getSender());
        String senderName = Objects.equals(event.getSender(), client.getUser().getProfileId())
                ? client.getUser().getName() : sender == null ? null : sender.getProfile().name();
        var message = event.getPlayerChatMessage();
        if (chatClient.receivePlayerChat(senderName, message == null ? null : message.signedContent(), event.getMessage())) {
            event.setCanceled(true);
        }
    }

    private static boolean hasClothConfig() {
        return ModList.get().isLoaded(CLOTH_CONFIG_MOD_ID);
    }
}
