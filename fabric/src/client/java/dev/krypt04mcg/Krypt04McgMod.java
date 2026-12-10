package dev.krypt04mcg;

import dev.krypt04mcg.command.CommandRegistrar;
import dev.krypt04mcg.input.Krypt04McgKeyBindings;
import dev.krypt04mcg.protocol.ChatFragmentPayload;
import dev.krypt04mcg.protocol.PublicKeyPayload;
import dev.krypt04mcg.update.UpdateChecker;
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.fabric.api.client.event.lifecycle.v1.ClientTickEvents;
//? if >=1.19.3
import net.fabricmc.fabric.api.client.message.v1.ClientReceiveMessageEvents;
import net.fabricmc.fabric.api.client.networking.v1.ClientPlayConnectionEvents;
import net.fabricmc.fabric.api.client.networking.v1.ClientPlayNetworking;
//? if <1.21.6 {
/*import net.fabricmc.fabric.api.client.rendering.v1.HudRenderCallback;
*///?} else {
import net.fabricmc.fabric.api.client.rendering.v1.hud.HudElementRegistry;
import net.fabricmc.fabric.api.client.rendering.v1.hud.VanillaHudElements;
//?}
//? if <1.20.5 {
/*import net.fabricmc.fabric.api.networking.v1.PacketByteBufs;
*///?} else
import net.fabricmc.fabric.api.networking.v1.PayloadTypeRegistry;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.client.Minecraft;
//? if <1.19.3
/*import net.minecraft.network.chat.Component;*/
//? if >=1.21.6
import net.minecraft.resources.Identifier;

public final class Krypt04McgMod implements ClientModInitializer {
    public static final String MOD_ID = Krypt04McgClient.MOD_ID;
    //? if <1.19.3 {
    /*private static final Krypt04McgClient chatClient = new Krypt04McgClient();
    *///?} else
    private final Krypt04McgClient chatClient = new Krypt04McgClient();

    @Override
    public void onInitializeClient() {
        var client = Minecraft.getInstance();
        //? if <1.20.5 {
        /*ClientPlayNetworking.registerGlobalReceiver(ChatFragmentPayload.CHANNEL, (minecraft, handler, buffer, sender) -> {
            var payload = ChatFragmentPayload.read(buffer);
            minecraft.execute(() -> chatClient.receivePayload(payload));
        });
        ClientPlayNetworking.registerGlobalReceiver(PublicKeyPayload.CHANNEL, (minecraft, handler, buffer, sender) -> {
            var payload = PublicKeyPayload.read(buffer);
            minecraft.execute(() -> chatClient.receivePayload(payload));
        });
        chatClient.initialize(client, FabricLoader.getInstance().getConfigDir().resolve("krypt04mcg-v2"),
                hasClothConfig(), channel -> client.getConnection() != null && ClientPlayNetworking.canSend(channel),
                payload -> {
                    var buffer = PacketByteBufs.create();
                    payload.write(buffer);
                    ClientPlayNetworking.send(ChatFragmentPayload.CHANNEL, buffer);
                }, payload -> {
                    var buffer = PacketByteBufs.create();
                    payload.write(buffer);
                    ClientPlayNetworking.send(PublicKeyPayload.CHANNEL, buffer);
                });
        *///?} else {
        //? if <26.1 {
        /*var outgoing = PayloadTypeRegistry.playC2S();
        var incoming = PayloadTypeRegistry.playS2C();
        *///?} else {
        var outgoing = PayloadTypeRegistry.serverboundPlay();
        var incoming = PayloadTypeRegistry.clientboundPlay();
        //?}
        outgoing.register(ChatFragmentPayload.TYPE, ChatFragmentPayload.CODEC);
        incoming.register(ChatFragmentPayload.TYPE, ChatFragmentPayload.CODEC);
        ClientPlayNetworking.registerGlobalReceiver(ChatFragmentPayload.TYPE, (payload, context) ->
                context.client().execute(() -> chatClient.receivePayload(payload)));
        outgoing.register(PublicKeyPayload.TYPE, PublicKeyPayload.CODEC);
        incoming.register(PublicKeyPayload.TYPE, PublicKeyPayload.CODEC);
        ClientPlayNetworking.registerGlobalReceiver(PublicKeyPayload.TYPE, (payload, context) ->
                context.client().execute(() -> chatClient.receivePayload(payload)));

        chatClient.initialize(client, FabricLoader.getInstance().getConfigDir().resolve("krypt04mcg-v2"),
                hasClothConfig(),
                channel -> client.getConnection() != null && ClientPlayNetworking.canSend(channel),
                ClientPlayNetworking::send, ClientPlayNetworking::send);
        //?}
        CommandRegistrar.register(chatClient::chat, chatClient::openChatScreen);
        Krypt04McgKeyBindings.register(chatClient::openChatScreen);
        ClientTickEvents.END_CLIENT_TICK.register(minecraft -> chatClient.tick());
        ClientPlayConnectionEvents.JOIN.register((handler, sender, minecraft) ->
                chatClient.joined(minecraft, Krypt04McgMod::currentVersion, UpdateChecker.Loader.FABRIC));
        ClientPlayConnectionEvents.DISCONNECT.register((handler, minecraft) -> chatClient.disconnect());
        //? if >=1.19.3 {
        ClientReceiveMessageEvents.ALLOW_CHAT.register((message, signed, sender, params, timestamp) ->
                !chatClient.receivePlayerChat(sender == null ? null :
                        //? if <1.21.9 {
                        /*sender.getName(),
                        *///?} else
                        sender.name(),
                        signed == null ? null : signed.signedContent(), message));
        ClientReceiveMessageEvents.ALLOW_GAME.register((message, overlay) ->
                !chatClient.receiveSystemChat(message, overlay));
        //?}
        //? if <1.21.6 {
        /*HudRenderCallback.EVENT.register((graphics, delta) -> chatClient.renderProgress(graphics));
        *///?} else {
        HudElementRegistry.attachElementAfter(VanillaHudElements.CHAT,
                Identifier.fromNamespaceAndPath(MOD_ID, "transfer_progress"),
                //? if <26.4 {
                /*(graphics, delta) -> chatClient.renderProgress(graphics));
                *///?} else
                chatClient::renderProgress);
        //?}
    }

    //? if <1.19.3 {
    /*public static boolean filterLegacyPlayerChat(String sender, String signedBody, Component displayed) {
        return chatClient.receivePlayerChat(sender, signedBody, displayed);
    }

    public static boolean filterLegacySystemChat(Component displayed, boolean overlay) {
        return chatClient.receiveSystemChat(displayed, overlay);
    }
    *///?}

    public static boolean hasClothConfig() {
        return FabricLoader.getInstance().isModLoaded("cloth-config");
    }

    private static String currentVersion() {
        return FabricLoader.getInstance().getModContainer(MOD_ID)
                .map(container -> container.getMetadata().getVersion().getFriendlyString())
                .orElse("");
    }
}
