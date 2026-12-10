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
        if ("key_share_offer".equals(key)) {
            String sender = (String) arguments[0];
            String command = "/k04m key accept " + sender;
            Component suggestion = Component.literal(command + " <fingerprint>").withStyle(style -> style
                    .withColor(ChatFormatting.AQUA)
                    //? if <1.21.5 {
                    /*.withClickEvent(new ClickEvent(ClickEvent.Action.SUGGEST_COMMAND, command + " ")));
                    *///?} else
                    .withClickEvent(new ClickEvent.SuggestCommand(command + " ")));
            system(Component.translatable("text.krypt04mcg.chat.key_share_offer",
                    sender, copyable((String) arguments[1])).append(" ").append(suggestion));
            return;
        }
        var message = Component.translatable("text.krypt04mcg.chat." + key, arguments);
        if ("invite_received".equals(key)) {
            String command = "/k04m mls accept " + arguments[0];
            message.append(" ").append(Component.literal(command).withStyle(style -> style
                    .withColor(ChatFormatting.AQUA)
                    .withUnderlined(true)
                    //? if <1.21.5 {
                    /*.withClickEvent(new ClickEvent(ClickEvent.Action.RUN_COMMAND, command))));
                    *///?} else
                    .withClickEvent(new ClickEvent.RunCommand(command))));
        }
        system(message);
    }

    public static void showCopyableExport(String hash, Path path) {
        system(Component.empty().append(copyable(hash)).append("  " + path));
    }

    private static Component copyable(String value) {
        return Component.literal(value).withStyle(style -> style
                .withColor(ChatFormatting.AQUA)
                .withUnderlined(true)
                //? if <1.21.5 {
                /*.withClickEvent(new ClickEvent(ClickEvent.Action.COPY_TO_CLIPBOARD, value)));
                *///?} else
                .withClickEvent(new ClickEvent.CopyToClipboard(value)));
    }

    public static void system(String text) {
        system(Component.literal(text));
    }

    private static void system(Component content) {
        var client = Minecraft.getInstance();
        client.execute(() -> {
            if (client.gui != null) {
                addSystemMessage(client,
                        Component.literal(messagePrefixWithSpace()).append(content));
            }
        });
    }

    public static void addSystemMessage(Minecraft client, Component message) {
        //? if <26.1 {
        /*client.gui.getChat().addMessage(message);
        *///?} else if <26.2 {
        /*client.gui.getChat().addClientSystemMessage(message);
        *///?} else
        client.gui.hud.getChat().addClientSystemMessage(message);
    }

    public static void showUpdateAvailable(Minecraft client, UpdateChecker.UpdateInfo update, String currentVersion) {
        if (client.gui == null) {
            return;
        }
        Component link = Component.literal(update.releasePageUrl()).withStyle(style -> style
                .withColor(ChatFormatting.AQUA)
                .withUnderlined(true)
                //? if <1.21.5 {
                /*.withClickEvent(new ClickEvent(ClickEvent.Action.OPEN_URL, update.releasePageUrl())));
                *///?} else
                .withClickEvent(new ClickEvent.OpenUrl(URI.create(update.releasePageUrl()))));
        addSystemMessage(client, Component.empty()
                .append(Component.literal(messagePrefixWithSpace()).withStyle(ChatFormatting.RED, ChatFormatting.BOLD))
                .append(Component.translatable("text.krypt04mcg.update.available", update.version(), currentVersion)
                        .withStyle(ChatFormatting.GOLD)));
        addSystemMessage(client, Component.empty()
                .append(Component.literal(messagePrefixWithSpace()).withStyle(ChatFormatting.RED, ChatFormatting.BOLD))
                .append(Component.translatable("text.krypt04mcg.update.link", link).withStyle(ChatFormatting.GRAY)));
    }
}
