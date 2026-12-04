package dev.krypt04mcg.command;

import dev.krypt04mcg.chat.ChatSendService;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.minecraft.commands.arguments.EntityArgument;
import net.neoforged.neoforge.client.event.RegisterClientCommandsEvent;
import net.neoforged.neoforge.common.NeoForge;

import java.util.function.Supplier;

public final class CommandRegistrar {
    private CommandRegistrar() {}

    public static void register(Supplier<ChatSendService> chat, Runnable openChatScreen) {
        var commands = new ChatCommandTree<CommandSourceStack>(chat, openChatScreen,
                () -> Commands.argument("player", EntityArgument.player()));
        NeoForge.EVENT_BUS.addListener((RegisterClientCommandsEvent event) ->
                event.getDispatcher().register(commands.root()));
    }
}
