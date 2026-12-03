package dev.krypt04mcg.command;

import com.mojang.brigadier.arguments.IntegerArgumentType;
import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import com.mojang.brigadier.context.CommandContext;
import dev.krypt04mcg.Krypt04McgMod;
import dev.krypt04mcg.chat.ChatSendService;
import net.minecraft.client.Minecraft;
import net.minecraft.commands.arguments.EntityArgument;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.neoforged.neoforge.client.event.RegisterClientCommandsEvent;
import net.neoforged.neoforge.common.NeoForge;

import java.util.function.BiFunction;

public final class CommandRegistrar {
    private CommandRegistrar() {}

    public static void register(Krypt04McgMod mod) {
        NeoForge.EVENT_BUS.addListener((RegisterClientCommandsEvent event) ->
                event.getDispatcher().register(root(mod)));
    }

    private static LiteralArgumentBuilder<CommandSourceStack> root(Krypt04McgMod mod) {
        return Commands.literal("k04m")
                .requires(source -> mod.chat() != null)
                .then(Commands.literal("gui").executes(ctx -> {
                    Minecraft.getInstance().schedule(mod::openChatScreen);
                    return 1;
                }))
                .then(Commands.literal("tell").then(Commands.argument("player", EntityArgument.player())
                        .then(Commands.argument("message", StringArgumentType.greedyString())
                                .executes(ctx -> mod.chat().send(PlayerArgument.name(ctx), text(ctx, "message")) ? 1 : 0))))
                .then(Commands.literal("gtell").then(Commands.argument("message", StringArgumentType.greedyString())
                        .executes(ctx -> mod.chat().send("#" + ChatSendService.GROUP, text(ctx, "message")) ? 1 : 0)))
                .then(Commands.literal("key")
                        .then(Commands.literal("export").executes(ctx -> mod.chat().exportKey()))
                        .then(Commands.literal("import").then(Commands.argument("player", EntityArgument.player())
                                .then(Commands.argument("fingerprint", StringArgumentType.word())
                                        .executes(ctx -> mod.chat().importContact(PlayerArgument.name(ctx), text(ctx, "fingerprint")))))))
                .then(Commands.literal("mls")
                        .then(Commands.literal("create").executes(ctx -> mod.chat().createGroup()))
                        .then(Commands.literal("invite").then(Commands.argument("player", EntityArgument.player())
                                .executes(ctx -> mod.chat().inviteMember(PlayerArgument.name(ctx)))))
                        .then(Commands.literal("accept").then(Commands.argument("player", EntityArgument.player())
                                .executes(ctx -> mod.chat().acceptInvite(PlayerArgument.name(ctx)))))
                        .then(Commands.literal("keypackage").executes(ctx -> mod.chat().exportKeyPackage()))
                        .then(Commands.literal("status").executes(ctx -> mod.chat().showGroup()))
                        .then(Commands.literal("leave").executes(ctx -> mod.chat().leaveGroup()))
                        .then(approved(mod, "add", ChatSendService::addMember))
                        .then(approved(mod, "join", ChatSendService::joinGroup))
                        .then(approved(mod, "apply", ChatSendService::applyCommit))
                        .then(Commands.literal("remove").then(Commands.argument("leaf", IntegerArgumentType.integer(0, 7))
                                .executes(ctx -> mod.chat().removeMember(IntegerArgumentType.getInteger(ctx, "leaf"))))));
    }

    private static LiteralArgumentBuilder<CommandSourceStack> approved(
            Krypt04McgMod mod, String action, BiFunction<ChatSendService, String, Integer> apply) {
        return Commands.literal(action).then(Commands.argument("sha256", StringArgumentType.word())
                .executes(ctx -> apply.apply(mod.chat(), text(ctx, "sha256"))));
    }

    private static String text(CommandContext<CommandSourceStack> context, String argument) {
        return StringArgumentType.getString(context, argument);
    }
}
