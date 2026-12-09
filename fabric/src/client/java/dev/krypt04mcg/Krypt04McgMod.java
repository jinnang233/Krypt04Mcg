package dev.krypt04mcg;

import dev.krypt04mcg.command.CommandRegistrar;
import dev.krypt04mcg.input.Krypt04McgKeyBindings;
import dev.krypt04mcg.protocol.ChatFragmentPayload;
import dev.krypt04mcg.protocol.PublicKeyPayload;
import dev.krypt04mcg.update.UpdateChecker;
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.fabric.api.client.event.lifecycle.v1.ClientTickEvents;
import net.fabricmc.fabric.api.client.message.v1.ClientReceiveMessageEvents;
import net.fabricmc.fabric.api.client.networking.v1.ClientPlayConnectionEvents;
import net.fabricmc.fabric.api.client.networking.v1.ClientPlayNetworking;
import net.fabricmc.fabric.api.client.rendering.v1.hud.HudElementRegistry;
import net.fabricmc.fabric.api.client.rendering.v1.hud.VanillaHudElements;
import net.fabricmc.fabric.api.networking.v1.PayloadTypeRegistry;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.client.Minecraft;
import net.minecraft.resources.Identifier;

public final class Krypt04McgMod implements ClientModInitializer {
    public static final String MOD_ID = Krypt04McgClient.MOD_ID;
    private final Krypt04McgClient chatClient = new Krypt04McgClient();

    @Override
    public void onInitializeClient() {
        PayloadTypeRegistry.serverboundPlay().register(ChatFragmentPayload.TYPE, ChatFragmentPayload.CODEC);
        PayloadTypeRegistry.clientboundPlay().register(ChatFragmentPayload.TYPE, ChatFragmentPayload.CODEC);
        ClientPlayNetworking.registerGlobalReceiver(ChatFragmentPayload.TYPE, (payload, context) ->
                context.client().execute(() -> chatClient.receivePayload(payload)));
        PayloadTypeRegistry.serverboundPlay().register(PublicKeyPayload.TYPE, PublicKeyPayload.CODEC);
        PayloadTypeRegistry.clientboundPlay().register(PublicKeyPayload.TYPE, PublicKeyPayload.CODEC);
        ClientPlayNetworking.registerGlobalReceiver(PublicKeyPayload.TYPE, (payload, context) ->
                context.client().execute(() -> chatClient.receivePayload(payload)));

        var client = Minecraft.getInstance();
        chatClient.initialize(client, FabricLoader.getInstance().getConfigDir().resolve("krypt04mcg-v2"),
                hasClothConfig(),
                type -> client.getConnection() != null && ClientPlayNetworking.canSend(type),
                ClientPlayNetworking::send);
        CommandRegistrar.register(chatClient::chat, chatClient::openChatScreen);
        Krypt04McgKeyBindings.register(chatClient::openChatScreen);
        ClientTickEvents.END_CLIENT_TICK.register(minecraft -> chatClient.tick());
        ClientPlayConnectionEvents.JOIN.register((handler, sender, minecraft) ->
                chatClient.joined(minecraft, Krypt04McgMod::currentVersion, UpdateChecker.Loader.FABRIC));
        ClientPlayConnectionEvents.DISCONNECT.register((handler, minecraft) -> chatClient.disconnect());
        ClientReceiveMessageEvents.ALLOW_CHAT.register((message, signed, sender, params, timestamp) ->
                !chatClient.receivePlayerChat(sender == null ? null : sender.name(),
                        signed == null ? null : signed.signedContent(), message));
        ClientReceiveMessageEvents.ALLOW_GAME.register((message, overlay) ->
                !chatClient.receiveSystemChat(message, overlay));
        HudElementRegistry.attachElementAfter(VanillaHudElements.CHAT,
                Identifier.fromNamespaceAndPath(MOD_ID, "transfer_progress"),
                //? if <26.4 {
                /*(graphics, delta) -> chatClient.renderProgress(graphics));
                *///?} else
                chatClient::renderProgress);
    }

    public static boolean hasClothConfig() {
        return FabricLoader.getInstance().isModLoaded("cloth-config");
    }

    private static String currentVersion() {
        return FabricLoader.getInstance().getModContainer(MOD_ID)
                .map(container -> container.getMetadata().getVersion().getFriendlyString())
                .orElse("");
    }
}
