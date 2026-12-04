package dev.krypt04mcg.client;

import dev.krypt04mcg.update.UpdateChecker;
import net.minecraft.ChatFormatting;
import net.minecraft.client.Minecraft;
import net.minecraft.network.chat.ClickEvent;
import net.minecraft.network.chat.Component;

import java.net.URI;
import java.nio.file.Path;

public final class ClientMessages {
    private static final String DEFAULT_MESSAGE_PREFIX = "[Krypt04Mcg]";
    private static volatile String messagePrefix = DEFAULT_MESSAGE_PREFIX;

    private ClientMessages() {}

    public static void setMessagePrefix(String configuredPrefix) {
        messagePrefix = configuredPrefix == null ? DEFAULT_MESSAGE_PREFIX : configuredPrefix;
    }

    public static String messagePrefix() {
        return messagePrefix;
    }

    private static String messagePrefixWithSpace() {
        return messagePrefix.isEmpty() ? "" : messagePrefix + " ";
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
