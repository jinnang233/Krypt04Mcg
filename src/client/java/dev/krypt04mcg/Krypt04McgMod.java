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
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.fabric.api.client.event.lifecycle.v1.ClientTickEvents;
import net.fabricmc.fabric.api.client.message.v1.ClientReceiveMessageEvents;
import net.fabricmc.fabric.api.client.networking.v1.ClientPlayNetworking;
import net.fabricmc.fabric.api.networking.v1.PayloadTypeRegistry;
import dev.krypt04mcg.protocol.ChatFragmentPayload;
import net.fabricmc.fabric.api.client.networking.v1.ClientPlayConnectionEvents;
import net.fabricmc.fabric.api.client.rendering.v1.hud.HudElementRegistry;
import net.fabricmc.fabric.api.client.rendering.v1.hud.VanillaHudElements;
import net.fabricmc.loader.api.FabricLoader;

public final class Krypt04McgMod implements ClientModInitializer {
    public static final String MOD_ID = "krypt04mcg";
    public static final Logger LOGGER = LoggerFactory.getLogger(MOD_ID);
    private final TransferProgressTracker progress = new TransferProgressTracker();
    private Krypt04McgConfig config;
    private ChatSendService chat;
    private TransferProgressHud hud;
    private boolean updateCheckStarted;

    @Override
    public void onInitializeClient() {
        PayloadTypeRegistry.serverboundPlay().register(ChatFragmentPayload.TYPE, ChatFragmentPayload.CODEC);
        PayloadTypeRegistry.clientboundPlay().register(ChatFragmentPayload.TYPE, ChatFragmentPayload.CODEC);
        ClientPlayNetworking.registerGlobalReceiver(ChatFragmentPayload.TYPE, (payload, context) ->
                context.client().execute(() -> {
                    if (chat == null) return;
                    if (payload.version() == ChatFragmentPayload.VERSION) {
                        chat.transport().receiveRelayFragment(payload.peer(), payload.fragment());
                    } else if (payload.version() == ChatFragmentPayload.CONTROL_VERSION) {
                        chat.transport().receiveLargeRelayFragment(payload.peer(), payload.fragment());
                    }
                }));
        initialize(Minecraft.getInstance(), FabricLoader.getInstance().getConfigDir().resolve("krypt04mcg-v2"));
        CommandRegistrar.register(this);
        Krypt04McgKeyBindings.register(this);
        ClientTickEvents.END_CLIENT_TICK.register(client -> tick());
        ClientPlayConnectionEvents.JOIN.register((handler, sender, client) -> joined(client));
        ClientPlayConnectionEvents.DISCONNECT.register((handler, client) -> disconnect());
        ClientReceiveMessageEvents.ALLOW_CHAT.register((message, signed, sender, params, timestamp) -> {
            if (chat == null) return true;
            var localPlayer = Minecraft.getInstance().getUser().getName();
            if (sender == null) {
                return !chat.transport().receiveDisplayedChat(message.getString(), localPlayer);
            }
            return !chat.transport().receivePlayerChat(sender.name(), signed == null ? null : signed.signedContent(),
                    message.getString(), localPlayer);
        });
        ClientReceiveMessageEvents.ALLOW_GAME.register((message, overlay) ->
                chat == null || overlay || !chat.transport().receiveDisplayedChat(
                        message.getString(), Minecraft.getInstance().getUser().getName()));
        HudElementRegistry.attachElementAfter(VanillaHudElements.CHAT,
                net.minecraft.resources.Identifier.fromNamespaceAndPath(MOD_ID, "transfer_progress"),
                (graphics, delta) -> {
                    if (hud != null) hud.render(graphics);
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
            chat.transport().setRelay(() -> client.getConnection() != null && ClientPlayNetworking.canSend(ChatFragmentPayload.TYPE),
                    (target, line) -> ClientPlayNetworking.send(new ChatFragmentPayload(target, line, ChatFragmentPayload.VERSION)));
            chat.transport().setLargeRelay((target, line) -> ClientPlayNetworking.send(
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
        String currentVersion = FabricLoader.getInstance().getModContainer(MOD_ID)
                .map(container -> container.getMetadata().getVersion().getFriendlyString())
                .orElse("");
        UpdateChecker.checkAsync(currentVersion, UpdateChecker.Loader.FABRIC, update ->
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
