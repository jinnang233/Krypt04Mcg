package dev.krypt04mcg.command;

import com.mojang.brigadier.arguments.ArgumentType;
import com.mojang.brigadier.arguments.IntegerArgumentType;
import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import com.mojang.brigadier.builder.RequiredArgumentBuilder;
import com.mojang.brigadier.context.CommandContext;
import com.mojang.brigadier.exceptions.CommandSyntaxException;
import dev.krypt04mcg.chat.ChatSendService;
import net.minecraft.client.Minecraft;
import net.minecraft.commands.arguments.selector.EntitySelector;

import java.util.function.BiFunction;
import java.util.function.Supplier;

final class ChatCommandTree<S> {
    private final Supplier<ChatSendService> chat;
    private final Runnable openChatScreen;
    private final Supplier<RequiredArgumentBuilder<S, EntitySelector>> player;

    ChatCommandTree(Supplier<ChatSendService> chat, Runnable openChatScreen,
                    Supplier<RequiredArgumentBuilder<S, EntitySelector>> player) {
        this.chat = chat;
        this.openChatScreen = openChatScreen;
        this.player = player;
    }

    LiteralArgumentBuilder<S> root() {
        return literal("k04m")
                .requires(source -> chat.get() != null)
                .then(literal("gui").executes(ctx -> {
                    //? if <1.21.2 {
                    /*Minecraft.getInstance().tell(openChatScreen);
                    *///?} else
                    Minecraft.getInstance().schedule(openChatScreen);
                    return 1;
                }))
                .then(literal("msg").then(player.get()
                        .then(argument("message", StringArgumentType.greedyString())
                                .executes(ctx -> chat.get().send(PlayerArgument.name(ctx), text(ctx, "message")) ? 1 : 0))))
                .then(literal("groupmsg").then(argument("message", StringArgumentType.greedyString())
                        .executes(ctx -> chat.get().send("#" + ChatSendService.GROUP, text(ctx, "message")) ? 1 : 0)))
                .then(keys())
                .then(mls());
    }

    private LiteralArgumentBuilder<S> keys() {
        return literal("key")
                .then(literal("export").executes(ctx -> chat.get().exportKey()))
                .then(literal("import").then(player.get()
                        .then(argument("fingerprint", StringArgumentType.word())
                                .executes(ctx -> chat.get().importContact(PlayerArgument.name(ctx), text(ctx, "fingerprint"))))))
                .then(literal("share").then(player.get()
                        .executes(ctx -> chat.get().shareKey(PlayerArgument.name(ctx)))))
                .then(literal("accept").then(player.get()
                        .then(argument("fingerprint", StringArgumentType.word())
                                .executes(ctx -> acceptSharedKey(ctx, false))
                                .then(literal("replace").executes(ctx -> acceptSharedKey(ctx, true))))));
    }

    private int acceptSharedKey(CommandContext<S> context, boolean replace) throws CommandSyntaxException {
        return chat.get().acceptSharedKey(PlayerArgument.name(context), text(context, "fingerprint"), replace);
    }

    private LiteralArgumentBuilder<S> mls() {
        return literal("mls")
                .then(literal("create").executes(ctx -> chat.get().createGroup()))
                .then(literal("invite").then(player.get().executes(ctx -> chat.get().inviteMember(PlayerArgument.name(ctx)))))
                .then(literal("accept").then(player.get().executes(ctx -> chat.get().acceptInvite(PlayerArgument.name(ctx)))))
                .then(literal("keypackage").executes(ctx -> chat.get().exportKeyPackage()))
                .then(literal("status").executes(ctx -> chat.get().showGroup()))
                .then(literal("leave").executes(ctx -> chat.get().leaveGroup()))
                .then(approved("add", ChatSendService::addMember))
                .then(approved("join", ChatSendService::joinGroup))
                .then(approved("apply", ChatSendService::applyCommit))
                .then(literal("remove").then(argument("leaf", IntegerArgumentType.integer(0, 7))
                        .executes(ctx -> chat.get().removeMember(IntegerArgumentType.getInteger(ctx, "leaf")))));
    }

    private LiteralArgumentBuilder<S> approved(String action, BiFunction<ChatSendService, String, Integer> apply) {
        return literal(action).then(argument("sha256", StringArgumentType.word())
                .executes(ctx -> apply.apply(chat.get(), text(ctx, "sha256"))));
    }

    private LiteralArgumentBuilder<S> literal(String name) {
        return LiteralArgumentBuilder.literal(name);
    }

    private <T> RequiredArgumentBuilder<S, T> argument(String name, ArgumentType<T> type) {
        return RequiredArgumentBuilder.argument(name, type);
    }

    private static String text(CommandContext<?> context, String argument) {
        return StringArgumentType.getString(context, argument);
    }
}
