package dev.krypt04mcg;

import dev.krypt04mcg.api.LocalRelayBridge;
import dev.krypt04mcg.chat.ChatSendService;
import dev.krypt04mcg.chat.TransferProgressTracker;
import dev.krypt04mcg.client.ClientMessages;
import dev.krypt04mcg.client.TransferProgressHud;
import dev.krypt04mcg.config.Krypt04McgConfig;
import dev.krypt04mcg.config.OptionalClothConfig;
import dev.krypt04mcg.gui.Krypt04McgChatScreen;
import dev.krypt04mcg.protocol.ChatFragmentPayload;
import dev.krypt04mcg.protocol.PublicKeyPayload;
import dev.krypt04mcg.update.UpdateChecker;
import dev.krypt04mcg.util.AccountStorage;
import net.minecraft.ChatFormatting;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.network.chat.Component;
import net.minecraft.resources.Identifier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;

final class Krypt04McgClient {
    static final String MOD_ID = "krypt04mcg";
    private static final Logger LOGGER = LoggerFactory.getLogger(MOD_ID);

    private final TransferProgressTracker progress = new TransferProgressTracker();
    private Krypt04McgConfig config;
    private ChatSendService chat;
    private TransferProgressHud hud;
    private boolean updateCheckStarted;
    private LocalRelayBridge bridge;

    void initialize(Minecraft client, Path base, boolean clothConfigInstalled,
                    Predicate<Identifier> canSend, Consumer<ChatFragmentPayload> sendChatFragment,
                    Consumer<PublicKeyPayload> sendPublicKey) {
        config = OptionalClothConfig.loadOrDefault(clothConfigInstalled);
        ClientMessages.setMessagePrefix(config.messagePrefix);
        try {
            var user = client.getUser();
            Path root = AccountStorage.resolve(base, user.getName(), user.getProfileId());
            chat = new ChatSendService(root, user.getName(), config, client::getConnection, line -> {
                var connection = client.getConnection();
                if (connection == null) throw new IllegalStateException("Not connected");
                //? if <1.19.3 {
                /*if (client.player == null) throw new IllegalStateException("Not connected");
                client.player.chatSigned(line, null);
                *///?} else
                connection.sendChat(line);
            }, ClientMessages::showChatNotice, ClientMessages::showCopyableExport);
            chat.transport().setProgressListener(progress);
            chat.transport().setRelay(() -> canSend.test(ChatFragmentPayload.CHANNEL), (target, line) ->
                    sendChatFragment.accept(new ChatFragmentPayload(target, line, ChatFragmentPayload.VERSION)));
            chat.transport().setLargeRelay((target, line) ->
                    sendChatFragment.accept(new ChatFragmentPayload(target, line, ChatFragmentPayload.CONTROL_VERSION)));
            chat.setPublicKeyRelay(() -> canSend.test(PublicKeyPayload.CHANNEL), (target, line) ->
                    sendPublicKey.accept(new PublicKeyPayload(target, line, PublicKeyPayload.VERSION)));
            hud = new TransferProgressHud(progress, config);
            String provider = System.getProperty("krypt04mcg.localRelayProvider");
            if (provider != null) {
                try {
                    bridge = new LocalRelayBridge(chat.transport().api(), Integer.parseInt(provider));
                } catch (IllegalArgumentException invalid) {
                    LOGGER.warn("Invalid or unavailable local relay provider ID");
                }
            }
            OptionalClothConfig.registerSaveListener(clothConfigInstalled, transportKey -> {
                ClientMessages.setMessagePrefix(config.messagePrefix);
                chat.applyConfig(transportKey);
            });
        } catch (Exception error) {
            LOGGER.error("Krypt04Mcg could not initialize", error);
        }
    }

    ChatSendService chat() {
        return chat;
    }

    void openChatScreen() {
        var client = Minecraft.getInstance();
        if (chat == null) return;
        var screen = new Krypt04McgChatScreen(chat, hud::render);
        //? if <26.2 {
        /*client.setScreen(screen);
        *///?} else
        client.gui.setScreen(screen);
    }

    void tick() {
        if (chat == null) return;
        try {
            chat.tick();
        } catch (RuntimeException error) {
            ClientMessages.system(error.getMessage());
        }
        if (bridge != null) {
            try {
                bridge.tick();
            } catch (IOException failure) {
                LOGGER.warn("Local relay bridge stopped", failure);
                closeBridge();
            }
        }
    }

    private void closeBridge() {
        if (bridge == null) return;
        try {
            bridge.close();
        } catch (IOException failure) {
            LOGGER.warn("Could not clean up local relay socket", failure);
        }
    }

    void disconnect() {
        closeBridge();
        if (chat != null) chat.disconnect();
        progress.clear();
    }

    void joined(Minecraft client, Supplier<String> version, UpdateChecker.Loader loader) {
        disconnect();
        if (chat == null) {
            ClientMessages.system("Krypt04Mcg could not initialize. See the client log.");
            return;
        }
        if (config.showDisclaimerWarning) {
            ClientMessages.addSystemMessage(client,
                    Component.translatable("text.krypt04mcg.warning.disclaimer").withStyle(ChatFormatting.GOLD));
        }
        if (bridge != null) {
            try {
                LOGGER.info("Local relay socket: {}", bridge.open());
            } catch (IOException | RuntimeException failure) {
                LOGGER.warn("Cannot open private local relay socket", failure);
            }
        }
        runUpdateCheck(client, version, loader);
    }

    boolean hasLoadedConfig() {
        return config != null;
    }

    void renderProgress(GuiGraphicsExtractor graphics) {
        if (hud != null) hud.render(graphics);
    }

    void receivePayload(ChatFragmentPayload payload) {
        if (chat == null) return;
        if (payload.version() == ChatFragmentPayload.VERSION) {
            chat.transport().receiveRelayFragment(payload.peer(), payload.fragment());
        } else if (payload.version() == ChatFragmentPayload.CONTROL_VERSION) {
            chat.transport().receiveLargeRelayFragment(payload.peer(), payload.fragment());
        }
    }

    void receivePayload(PublicKeyPayload payload) {
        if (chat != null && payload.version() == PublicKeyPayload.VERSION) {
            chat.receivePublicKeyFragment(payload.peer(), payload.fragment());
        }
    }

    boolean receivePlayerChat(String sender, String signedBody, Component displayed) {
        if (chat == null) return false;
        String localPlayer = Minecraft.getInstance().getUser().getName();
        return sender == null
                ? chat.transport().receiveDisplayedChat(displayed.getString(), localPlayer)
                : chat.transport().receivePlayerChat(sender, signedBody, displayed.getString(), localPlayer);
    }

    boolean receiveSystemChat(Component displayed, boolean overlay) {
        return !overlay && receivePlayerChat(null, null, displayed);
    }

    private void runUpdateCheck(Minecraft client, Supplier<String> version, UpdateChecker.Loader loader) {
        if (updateCheckStarted || !config.enableUpdateCheck) {
            return;
        }
        updateCheckStarted = true;
        String currentVersion = version.get();
        UpdateChecker.checkAsync(currentVersion, loader, update ->
                client.execute(() -> {
                    if (config.enableUpdateCheck) {
                        ClientMessages.showUpdateAvailable(client, update, currentVersion);
                    }
                }));
    }
}
