package dev.krypt04mcg;

import dev.krypt04mcg.chat.ChatSendService;
import dev.krypt04mcg.chat.TransferProgressTracker;
import dev.krypt04mcg.client.ClientMessages;
import dev.krypt04mcg.client.TransferProgressHud;
import dev.krypt04mcg.command.CommandRegistrar;
import dev.krypt04mcg.config.Krypt04McgConfig;
import dev.krypt04mcg.config.OptionalClothConfig;
import dev.krypt04mcg.gui.Krypt04McgChatScreen;
import dev.krypt04mcg.input.Krypt04McgKeyBindings;
import dev.krypt04mcg.update.UpdateChecker;
import dev.krypt04mcg.util.AccountStorage;
import net.minecraft.ChatFormatting;
import net.minecraft.client.Minecraft;
import net.minecraft.network.chat.ClickEvent;
import net.minecraft.network.chat.Component;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.nio.file.Path;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.ModContainer;
import net.neoforged.fml.common.Mod;
import net.neoforged.neoforge.client.event.ClientChatReceivedEvent;
import net.neoforged.neoforge.client.network.ClientPacketDistributor;
import net.neoforged.neoforge.client.network.event.RegisterClientPayloadHandlersEvent;
import net.neoforged.neoforge.network.event.RegisterPayloadHandlersEvent;
import net.neoforged.neoforge.network.registration.NetworkRegistry;
import dev.krypt04mcg.protocol.ChatFragmentPayload;
import net.neoforged.neoforge.client.event.ClientPlayerNetworkEvent;
import net.neoforged.neoforge.client.event.ClientTickEvent;
import net.neoforged.neoforge.client.event.RegisterGuiLayersEvent;
import net.neoforged.neoforge.client.gui.IConfigScreenFactory;
import net.neoforged.neoforge.common.NeoForge;

@Mod(value = Krypt04McgMod.MOD_ID, dist = Dist.CLIENT)
public final class Krypt04McgMod {
    public static final String MOD_ID = "krypt04mcg";
    public static final Logger LOGGER = LoggerFactory.getLogger(MOD_ID);
    private final TransferProgressTracker progress = new TransferProgressTracker();
    private Krypt04McgConfig config;
    private ChatSendService chat;
    private TransferProgressHud hud;
    private boolean updateCheckStarted;

    private final ModContainer container;

    public Krypt04McgMod(IEventBus modBus, ModContainer container) {
        this.container = container;
        modBus.addListener((RegisterPayloadHandlersEvent event) -> event.registrar("1").optional()
                .playBidirectional(ChatFragmentPayload.TYPE, ChatFragmentPayload.CODEC, (payload, context) -> {}));
        modBus.addListener((RegisterClientPayloadHandlersEvent event) ->
                event.register(ChatFragmentPayload.TYPE, (payload, context) -> context.enqueueWork(() -> {
                    if (chat == null) return;
                    if (payload.version() == ChatFragmentPayload.VERSION) {
                        chat.transport().receiveRelayFragment(payload.peer(), payload.fragment());
                    } else if (payload.version() == ChatFragmentPayload.CONTROL_VERSION) {
                        chat.transport().receiveLargeRelayFragment(payload.peer(), payload.fragment());
                    }
                })));
        modBus.addListener((RegisterGuiLayersEvent event) -> event.registerAboveAll(
                net.minecraft.resources.Identifier.fromNamespaceAndPath(MOD_ID, "transfer_progress"),
                (graphics, delta) -> {
                    if (hud != null) hud.render(graphics);
                }));
        container.registerExtensionPoint(IConfigScreenFactory.class, (client, parent) ->
                dev.krypt04mcg.config.OptionalClothConfigScreens.configScreenFactory().apply(parent));
        Krypt04McgKeyBindings.register(this, modBus);
        CommandRegistrar.register(this);
        NeoForge.EVENT_BUS.addListener((ClientTickEvent.Post event) -> {
            if (config == null) {
                var client = Minecraft.getInstance();
                initialize(client, client.gameDirectory.toPath().resolve("config").resolve("krypt04mcg-v2"));
            }
            tick();
        });
        NeoForge.EVENT_BUS.addListener((ClientPlayerNetworkEvent.LoggingIn event) -> joined(Minecraft.getInstance()));
        NeoForge.EVENT_BUS.addListener((ClientPlayerNetworkEvent.LoggingOut event) -> disconnect());
        NeoForge.EVENT_BUS.addListener((ClientChatReceivedEvent.Player event) -> {
            var client = Minecraft.getInstance();
            var connection = client.getConnection();
            if (chat == null || connection == null) return;
            var localPlayer = client.getUser().getName();
            var sender = connection.getPlayerInfo(event.getSender());
            String senderName = java.util.Objects.equals(event.getSender(), client.getUser().getProfileId())
                    ? localPlayer : sender == null ? null : sender.getProfile().name();
            var message = event.getPlayerChatMessage();
            boolean fragment = senderName == null
                    ? chat.transport().receiveDisplayedChat(event.getMessage().getString(), localPlayer)
                    : chat.transport().receivePlayerChat(senderName, message == null ? null : message.signedContent(),
                            event.getMessage().getString(), localPlayer);
            if (fragment) event.setCanceled(true);
        });
        NeoForge.EVENT_BUS.addListener((ClientChatReceivedEvent.System event) -> {
            if (chat != null && !event.isOverlay() && chat.transport().receiveDisplayedChat(
                    event.getMessage().getString(), Minecraft.getInstance().getUser().getName())) {
                event.setCanceled(true);
            }
        });
    }

    private void initialize(Minecraft client, Path base) {
        config = OptionalClothConfig.loadOrDefault();
        ClientMessages.setMessagePrefix(config.messagePrefix);
        try {
            var user = client.getUser();
            Path root = AccountStorage.resolve(base, user.getName(), user.getProfileId());
            chat = new ChatSendService(root, user.getName(), config, client::getConnection, line -> {
                var connection = client.getConnection();
                if (connection == null) throw new IllegalStateException("Not connected");
                connection.sendChat(line);
            }, this::showChatNotice, this::showCopyableExport);
            chat.transport().setProgressListener(progress);
            chat.transport().setRelay(() -> {
                var connection = client.getConnection();
                return connection != null && NetworkRegistry.hasChannel(connection, ChatFragmentPayload.TYPE.id());
            }, (target, line) -> ClientPacketDistributor.sendToServer(
                    new ChatFragmentPayload(target, line, ChatFragmentPayload.VERSION)));
            chat.transport().setLargeRelay((target, line) -> ClientPacketDistributor.sendToServer(
                    new ChatFragmentPayload(target, line, ChatFragmentPayload.CONTROL_VERSION)));
            hud = new TransferProgressHud(progress, config);
            OptionalClothConfig.registerSaveListener(updated -> {
                ClientMessages.setMessagePrefix(updated.messagePrefix);
                chat.applyConfig(updated);
            });
        } catch (Exception error) {
            LOGGER.error("Krypt04Mcg could not initialize", error);
        }
    }

    public ChatSendService chat() {
        return chat;
    }

    public void openChatScreen() {
        var client = Minecraft.getInstance();
        if (chat != null) client.gui.setScreen(new Krypt04McgChatScreen(chat, hud::render));
    }

    private void tick() {
        if (chat == null) return;
        try {
            chat.transport().tick();
        } catch (RuntimeException error) {
            system(error.getMessage());
        }
    }

    private void disconnect() {
        if (chat != null) chat.disconnect();
        progress.clear();
    }

    private void joined(Minecraft client) {
        disconnect();
        if (chat == null) {
            system("Krypt04Mcg could not initialize. See the client log.");
            return;
        }
        if (config.showDisclaimerWarning) {
            client.gui.hud.getChat().addClientSystemMessage(
                    Component.translatable("text.krypt04mcg.warning.disclaimer").withStyle(ChatFormatting.GOLD));
        }
        runUpdateCheck(client);
    }

    private void showChatNotice(String key, Object... arguments) {
        var message = Component.translatable("text.krypt04mcg.chat." + key, arguments);
        if ("invite_received".equals(key)) {
            String command = "/k04m mls accept " + arguments[0];
            message.append(" ").append(Component.literal(command).withStyle(style -> style
                    .withColor(ChatFormatting.AQUA)
                    .withUnderlined(true)
                    .withClickEvent(new ClickEvent.RunCommand(command))));
        }
        system(message);
    }

    private void showCopyableExport(String hash, Path path) {
        var copyableHash = Component.literal(hash).withStyle(style -> style
                .withColor(ChatFormatting.AQUA)
                .withUnderlined(true)
                .withClickEvent(new ClickEvent.CopyToClipboard(hash)));
        system(Component.empty().append(copyableHash).append("  " + path));
    }

    private void system(String text) {
        system(Component.literal(text));
    }

    private void system(Component content) {
        var client = Minecraft.getInstance();
        client.execute(() -> {
            if (client.gui != null) {
                client.gui.hud.getChat().addClientSystemMessage(
                        Component.literal(ClientMessages.messagePrefixWithSpace()).append(content));
            }
        });
    }

    private void runUpdateCheck(Minecraft client) {
        if (updateCheckStarted || !config.enableUpdateCheck) {
            return;
        }
        updateCheckStarted = true;
        String currentVersion = container.getModInfo().getVersion().toString();
        UpdateChecker.checkAsync(currentVersion, UpdateChecker.Loader.NEOFORGE, update ->
                client.execute(() -> {
                    if (config.enableUpdateCheck) {
                        showUpdateAvailable(client, update, currentVersion);
                    }
                }));
    }

    private void showUpdateAvailable(Minecraft client, UpdateChecker.UpdateInfo update, String currentVersion) {
        if (client.gui == null) {
            return;
        }
        Component link = Component.literal(update.releasePageUrl()).withStyle(style -> style
                .withColor(ChatFormatting.AQUA)
                .withUnderlined(true)
                .withClickEvent(new ClickEvent.OpenUrl(URI.create(update.releasePageUrl()))));
        client.gui.hud.getChat().addClientSystemMessage(Component.empty()
                .append(Component.literal(ClientMessages.messagePrefixWithSpace()).withStyle(ChatFormatting.RED, ChatFormatting.BOLD))
                .append(Component.translatable("text.krypt04mcg.update.available", update.version(), currentVersion)
                        .withStyle(ChatFormatting.GOLD)));
        client.gui.hud.getChat().addClientSystemMessage(Component.empty()
                .append(Component.literal(ClientMessages.messagePrefixWithSpace()).withStyle(ChatFormatting.RED, ChatFormatting.BOLD))
                .append(Component.translatable("text.krypt04mcg.update.link", link).withStyle(ChatFormatting.GRAY)));
    }
}
