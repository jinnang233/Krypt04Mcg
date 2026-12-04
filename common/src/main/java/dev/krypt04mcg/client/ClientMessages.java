package dev.krypt04mcg.client;

import dev.krypt04mcg.update.UpdateChecker;
import net.minecraft.ChatFormatting;
import net.minecraft.client.Minecraft;
import net.minecraft.client.resources.language.I18n;
import net.minecraft.network.chat.ClickEvent;
import net.minecraft.network.chat.Component;

import java.net.URI;
import java.nio.file.Path;

public final class ClientMessages {
    private static final String DEFAULT_MESSAGE_PREFIX = "[Krypt04Mcg]";
    private static volatile String messagePrefix = DEFAULT_MESSAGE_PREFIX;

    /**
     * Prevents direct instantiation of this stateless utility.
     */
    private ClientMessages() {
    }

    /**
     * Updates the message prefix used by the client messages.
     *
     * @param configuredPrefix the configured prefix supplied to this operation
     */
    public static void setMessagePrefix(String configuredPrefix) {
        messagePrefix = configuredPrefix == null ? DEFAULT_MESSAGE_PREFIX : configuredPrefix;
    }

    /**
     * Returns the recorded message prefix for the client messages.
     *
     * @return the result described above
     */
    public static String messagePrefix() {
        return messagePrefix;
    }

    /**
     * Performs the message prefix with space operation for the client messages.
     *
     * @return the result described above
     */
    public static String messagePrefixWithSpace() {
        return messagePrefix.isEmpty() ? "" : messagePrefix + " ";
    }

    /**
     * Performs the tr operation for the client messages.
     *
     * @param key the cryptographic key material for this operation
     * @param args the args supplied to this operation
     * @return the result described above
     */
    public static String tr(String key, Object... args) {
        return applyMessagePrefix(I18n.get(key, args));
    }

    /**
     * Returns the recorded message for the client messages.
     *
     * @param message the message supplied to this operation
     * @return the result described above
     */
    private static String applyMessagePrefix(String message) {
        if (message.startsWith(DEFAULT_MESSAGE_PREFIX)) {
            return (messagePrefix + message.substring(DEFAULT_MESSAGE_PREFIX.length())).stripLeading();
        }
        return message;
    }

    public static void showChatNotice(String key, Object... arguments) {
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

    public static void showCopyableExport(String hash, Path path) {
        var copyableHash = Component.literal(hash).withStyle(style -> style
                .withColor(ChatFormatting.AQUA)
                .withUnderlined(true)
                .withClickEvent(new ClickEvent.CopyToClipboard(hash)));
        system(Component.empty().append(copyableHash).append("  " + path));
    }

    public static void system(String text) {
        system(Component.literal(text));
    }

    private static void system(Component content) {
        var client = Minecraft.getInstance();
        client.execute(() -> {
            if (client.gui != null) {
                client.gui.hud.getChat().addClientSystemMessage(
                        Component.literal(messagePrefixWithSpace()).append(content));
            }
        });
    }

    public static void showUpdateAvailable(Minecraft client, UpdateChecker.UpdateInfo update, String currentVersion) {
        if (client.gui == null) {
            return;
        }
        Component link = Component.literal(update.releasePageUrl()).withStyle(style -> style
                .withColor(ChatFormatting.AQUA)
                .withUnderlined(true)
                .withClickEvent(new ClickEvent.OpenUrl(URI.create(update.releasePageUrl()))));
        client.gui.hud.getChat().addClientSystemMessage(Component.empty()
                .append(Component.literal(messagePrefixWithSpace()).withStyle(ChatFormatting.RED, ChatFormatting.BOLD))
                .append(Component.translatable("text.krypt04mcg.update.available", update.version(), currentVersion)
                        .withStyle(ChatFormatting.GOLD)));
        client.gui.hud.getChat().addClientSystemMessage(Component.empty()
                .append(Component.literal(messagePrefixWithSpace()).withStyle(ChatFormatting.RED, ChatFormatting.BOLD))
                .append(Component.translatable("text.krypt04mcg.update.link", link).withStyle(ChatFormatting.GRAY)));
    }
}
