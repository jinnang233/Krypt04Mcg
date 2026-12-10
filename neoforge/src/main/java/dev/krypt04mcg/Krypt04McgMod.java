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
//? if <1.20.6
/*import net.neoforged.fml.loading.FMLEnvironment;*/
//? if <1.20.5 {
/*import net.neoforged.neoforge.client.ConfigScreenHandler.ConfigScreenFactory;
import net.neoforged.neoforge.client.event.RegisterGuiOverlaysEvent;
import net.neoforged.neoforge.event.TickEvent;
*///?} else {
import net.neoforged.neoforge.client.event.ClientTickEvent;
import net.neoforged.neoforge.client.event.RegisterGuiLayersEvent;
import net.neoforged.neoforge.client.gui.IConfigScreenFactory;
import net.neoforged.neoforge.network.event.RegisterPayloadHandlersEvent;
//?}
//? if =1.20.1 {
/*import io.netty.buffer.Unpooled;
import net.minecraft.network.protocol.game.ServerboundCustomPayloadPacket;
*///?} else if <1.20.4 {
/*import net.minecraft.network.protocol.common.ServerboundCustomPayloadPacket;
*///?}
//? if <1.20.4 {
/*import net.minecraft.network.FriendlyByteBuf;
import net.neoforged.fml.ModLoadingContext;
import net.neoforged.fml.javafmlmod.FMLJavaModLoadingContext;
import net.neoforged.neoforge.network.NetworkEvent;
import net.neoforged.neoforge.network.NetworkRegistry;
import net.neoforged.neoforge.network.event.EventNetworkChannel;
import java.util.function.Consumer;
import java.util.function.Function;
*///?} else if <1.20.5 {
/*import net.minecraft.network.protocol.PacketFlow;
import net.neoforged.neoforge.network.PacketDistributor;
import net.neoforged.neoforge.network.event.RegisterPayloadHandlerEvent;
import net.neoforged.neoforge.network.registration.NetworkRegistry;
*///?} else if <1.21.7 {
/*import net.neoforged.neoforge.network.PacketDistributor;
import net.neoforged.neoforge.network.registration.NetworkRegistry;
*///?} else {
import net.neoforged.neoforge.client.network.ClientPacketDistributor;
import net.neoforged.neoforge.client.network.event.RegisterClientPayloadHandlersEvent;
import net.neoforged.neoforge.network.registration.NetworkRegistry;
//?}
import net.neoforged.neoforge.common.NeoForge;

import java.util.Objects;

//? if <1.20.6 {
/*@Mod(Krypt04McgMod.MOD_ID)
*///?} else
@Mod(value = Krypt04McgMod.MOD_ID, dist = Dist.CLIENT)
public final class Krypt04McgMod {
    public static final String MOD_ID = Krypt04McgClient.MOD_ID;
    static final String CLOTH_CONFIG_MOD_ID = "cloth_config";
    private Krypt04McgClient chatClient;
    //? if <1.20.4 {
    /*private EventNetworkChannel fragmentChannel;
    private EventNetworkChannel keyChannel;
    *///?}

    //? if <1.20.4 {
    /*public Krypt04McgMod() {
        IEventBus modBus = FMLJavaModLoadingContext.get().getModEventBus();
        ModContainer container = ModLoadingContext.get().getActiveContainer();
    *///?} else
    public Krypt04McgMod(IEventBus modBus, ModContainer container) {
        //? if <1.20.6 {
        /*if (FMLEnvironment.dist != Dist.CLIENT) {
            return;
        }
        *///?}
        chatClient = new Krypt04McgClient();
        //? if <1.20.4 {
        /*fragmentChannel = legacyChannel(ChatFragmentPayload.CHANNEL, ChatFragmentPayload::read, chatClient::receivePayload);
        keyChannel = legacyChannel(PublicKeyPayload.CHANNEL, PublicKeyPayload::read, chatClient::receivePayload);
        *///?} else if <1.20.5 {
        /*modBus.addListener((RegisterPayloadHandlerEvent event) -> {
            var registrar = event.registrar(MOD_ID).versioned("1").optional();
            registrar.play(ChatFragmentPayload.CHANNEL, ChatFragmentPayload::read, (payload, context) -> {
                if (context.flow() == PacketFlow.CLIENTBOUND) {
                    Minecraft.getInstance().execute(() -> chatClient.receivePayload(payload));
                }
            });
            registrar.play(PublicKeyPayload.CHANNEL, PublicKeyPayload::read, (payload, context) -> {
                if (context.flow() == PacketFlow.CLIENTBOUND) {
                    Minecraft.getInstance().execute(() -> chatClient.receivePayload(payload));
                }
            });
        });
        *///?}
        //? if <1.20.5 {
        /*modBus.addListener((RegisterGuiOverlaysEvent event) -> event.registerAboveAll(
                "transfer_progress", (gui, graphics, partialTick, width, height) -> chatClient.renderProgress(graphics)));
        container.registerExtensionPoint(ConfigScreenFactory.class, () -> new ConfigScreenFactory((client, parent) ->
                OptionalClothConfig.configScreenFactory(hasClothConfig()).apply(parent)));
        *///?} else {
        modBus.addListener((RegisterPayloadHandlersEvent event) -> {
            var registrar = event.registrar("1").optional();
            //? if <1.21.7 {
            /*registrar.playBidirectional(ChatFragmentPayload.TYPE, ChatFragmentPayload.CODEC,
                    (payload, context) -> context.enqueueWork(() -> chatClient.receivePayload(payload)));
            registrar.playBidirectional(PublicKeyPayload.TYPE, PublicKeyPayload.CODEC,
                    (payload, context) -> context.enqueueWork(() -> chatClient.receivePayload(payload)));
            *///?} else {
            registrar.playBidirectional(ChatFragmentPayload.TYPE, ChatFragmentPayload.CODEC, (payload, context) -> {});
            registrar.playBidirectional(PublicKeyPayload.TYPE, PublicKeyPayload.CODEC, (payload, context) -> {});
            //?}
        });
        //? if >=1.21.7 {
        modBus.addListener((RegisterClientPayloadHandlersEvent event) -> {
            event.register(ChatFragmentPayload.TYPE, (payload, context) ->
                    context.enqueueWork(() -> chatClient.receivePayload(payload)));
            event.register(PublicKeyPayload.TYPE, (payload, context) ->
                    context.enqueueWork(() -> chatClient.receivePayload(payload)));
        });
        //?}
        modBus.addListener((RegisterGuiLayersEvent event) -> event.registerAboveAll(
                //? if <1.21 {
                /*new Identifier(MOD_ID, "transfer_progress"),
                *///?} else
                Identifier.fromNamespaceAndPath(MOD_ID, "transfer_progress"),
                //? if <26.4 {
                /*(graphics, delta) -> chatClient.renderProgress(graphics)));
                *///?} else
                chatClient::renderProgress));
        container.registerExtensionPoint(IConfigScreenFactory.class, (client, parent) ->
                OptionalClothConfig.configScreenFactory(hasClothConfig()).apply(parent));
        //?}
        Krypt04McgKeyBindings.register(chatClient::openChatScreen, modBus);
        CommandRegistrar.register(chatClient::chat, chatClient::openChatScreen);
        //? if <1.20.5 {
        /*NeoForge.EVENT_BUS.addListener((TickEvent.ClientTickEvent event) -> {
            if (event.phase == TickEvent.Phase.END) tick();
        });
        *///?} else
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
                    hasClothConfig(), channel -> {
                        var connection = client.getConnection();
                        //? if <1.20.4 {
                        /*return connection != null && (ChatFragmentPayload.CHANNEL.equals(channel) ? fragmentChannel : keyChannel)
                                .isRemotePresent(connection.getConnection());
                        *///?} else if <1.20.5 {
                        /*return connection != null && NetworkRegistry.getInstance().isConnected(connection, channel);
                        *///?} else
                        return connection != null && NetworkRegistry.hasChannel(connection, channel);
                    },
                    //? if =1.20.1 {
                    /*payload -> sendLegacy(ChatFragmentPayload.CHANNEL, payload::write),
                    payload -> sendLegacy(PublicKeyPayload.CHANNEL, payload::write));
                    *///?} else if <1.20.4 {
                    /*payload -> client.getConnection().send(new ServerboundCustomPayloadPacket(payload)),
                    payload -> client.getConnection().send(new ServerboundCustomPayloadPacket(payload)));
                    *///?} else if <1.20.5 {
                    /*payload -> PacketDistributor.SERVER.noArg().send(payload),
                    payload -> PacketDistributor.SERVER.noArg().send(payload));
                    *///?} else if <1.21.7 {
                    /*PacketDistributor::sendToServer, PacketDistributor::sendToServer);
                    *///?} else
                    ClientPacketDistributor::sendToServer, ClientPacketDistributor::sendToServer);
        }
        chatClient.tick();
    }

    //? if <1.20.4 {
    /*private static <T> EventNetworkChannel legacyChannel(Identifier id, Function<FriendlyByteBuf, T> read,
                                                           Consumer<T> receive) {
        var acceptsVersion = NetworkRegistry.acceptMissingOr("1");
        var channel = NetworkRegistry.newEventChannel(id, () -> "1", acceptsVersion, acceptsVersion);
        //? if =1.20.1
        channel.addListener((NetworkEvent.ClientCustomPayloadEvent event) -> {
        //? if >1.20.1
        //channel.addListener((NetworkEvent.ServerCustomPayloadEvent event) -> {
            var payload = read.apply(event.getPayload());
            //? if =1.20.1
            var context = event.getSource().get();
            //? if >1.20.1
            //var context = event.getSource();
            context.enqueueWork(() -> receive.accept(payload));
            context.setPacketHandled(true);
        });
        return channel;
    }
    *///?}

    //? if =1.20.1 {
    /*private static void sendLegacy(Identifier channel, Consumer<FriendlyByteBuf> write) {
        var connection = Minecraft.getInstance().getConnection();
        if (connection == null) throw new IllegalStateException("Not connected");
        var buffer = new FriendlyByteBuf(Unpooled.buffer());
        write.accept(buffer);
        connection.send(new ServerboundCustomPayloadPacket(channel, buffer));
    }
    *///?}

    private void receivePlayerChat(ClientChatReceivedEvent.Player event) {
        var client = Minecraft.getInstance();
        var connection = client.getConnection();
        if (chatClient.chat() == null || connection == null) return;

        var sender = connection.getPlayerInfo(event.getSender());
        String senderName = Objects.equals(event.getSender(), client.getUser().getProfileId())
                ? client.getUser().getName() : sender == null ? null :
                //? if <1.21.9 {
                /*sender.getProfile().getName();
                *///?} else
                sender.getProfile().name();
        var message = event.getPlayerChatMessage();
        if (chatClient.receivePlayerChat(senderName, message == null ? null : message.signedContent(), event.getMessage())) {
            event.setCanceled(true);
        }
    }

    private static boolean hasClothConfig() {
        return ModList.get().isLoaded(CLOTH_CONFIG_MOD_ID);
    }
}
