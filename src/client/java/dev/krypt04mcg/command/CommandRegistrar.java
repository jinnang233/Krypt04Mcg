package dev.krypt04mcg.command;

import com.mojang.brigadier.arguments.IntegerArgumentType;
import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import com.mojang.brigadier.context.CommandContext;
import dev.krypt04mcg.Krypt04McgMod;
import dev.krypt04mcg.chat.ChatSendService;
import net.minecraft.client.Minecraft;
import net.minecraft.commands.arguments.EntityArgument;
import net.fabricmc.fabric.api.client.command.v2.ClientCommands;
import net.fabricmc.fabric.api.client.command.v2.ClientCommandRegistrationCallback;
import net.fabricmc.fabric.api.client.command.v2.FabricClientCommandSource;

import java.util.function.BiFunction;

public final class CommandRegistrar {
    private CommandRegistrar() {}

    public static void register(Krypt04McgMod mod) {
        ClientCommandRegistrationCallback.EVENT.register((dispatcher, access) -> dispatcher.register(root(mod)));
    }

    private static LiteralArgumentBuilder<FabricClientCommandSource> root(Krypt04McgMod mod) {
        return ClientCommands.literal("k04m")
                .requires(source -> mod.chat() != null)
                .then(ClientCommands.literal("gui").executes(ctx -> {
                    Minecraft.getInstance().schedule(mod::openChatScreen);
                    return 1;
                }))
                .then(ClientCommands.literal("tell").then(ClientCommands.argument("player", EntityArgument.player())
                        .then(ClientCommands.argument("message", StringArgumentType.greedyString())
                                .executes(ctx -> mod.chat().send(PlayerArgument.name(ctx), text(ctx, "message")) ? 1 : 0))))
                .then(ClientCommands.literal("gtell").then(ClientCommands.argument("message", StringArgumentType.greedyString())
                        .executes(ctx -> mod.chat().send("#" + ChatSendService.GROUP, text(ctx, "message")) ? 1 : 0)))
                .then(ClientCommands.literal("key")
                        .then(ClientCommands.literal("export").executes(ctx -> mod.chat().exportKey()))
                        .then(ClientCommands.literal("import").then(ClientCommands.argument("player", EntityArgument.player())
                                .then(ClientCommands.argument("fingerprint", StringArgumentType.word())
                                        .executes(ctx -> mod.chat().importContact(PlayerArgument.name(ctx), text(ctx, "fingerprint")))))))
                .then(ClientCommands.literal("mls")
                        .then(ClientCommands.literal("create").executes(ctx -> mod.chat().createGroup()))
                        .then(ClientCommands.literal("invite").then(ClientCommands.argument("player", EntityArgument.player())
                                .executes(ctx -> mod.chat().inviteMember(PlayerArgument.name(ctx)))))
                        .then(ClientCommands.literal("accept").then(ClientCommands.argument("player", EntityArgument.player())
                                .executes(ctx -> mod.chat().acceptInvite(PlayerArgument.name(ctx)))))
                        .then(ClientCommands.literal("keypackage").executes(ctx -> mod.chat().exportKeyPackage()))
                        .then(ClientCommands.literal("status").executes(ctx -> mod.chat().showGroup()))
                        .then(ClientCommands.literal("leave").executes(ctx -> mod.chat().leaveGroup()))
                        .then(approved(mod, "add", ChatSendService::addMember))
                        .then(approved(mod, "join", ChatSendService::joinGroup))
                        .then(approved(mod, "apply", ChatSendService::applyCommit))
                        .then(ClientCommands.literal("remove").then(ClientCommands.argument("leaf", IntegerArgumentType.integer(0, 7))
                                .executes(ctx -> mod.chat().removeMember(IntegerArgumentType.getInteger(ctx, "leaf"))))));
    }

    private static LiteralArgumentBuilder<FabricClientCommandSource> approved(
            Krypt04McgMod mod, String action, BiFunction<ChatSendService, String, Integer> apply) {
        return ClientCommands.literal(action).then(ClientCommands.argument("sha256", StringArgumentType.word())
                .executes(ctx -> apply.apply(mod.chat(), text(ctx, "sha256"))));
    }

    private static String text(CommandContext<FabricClientCommandSource> context, String argument) {
        return StringArgumentType.getString(context, argument);
    }
}
