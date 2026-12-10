package dev.krypt04mcg.command;

import dev.krypt04mcg.chat.ChatSendService;
import net.fabricmc.fabric.api.client.command.v2.ClientCommandRegistrationCallback;
//? if <26.1 {
/*import net.fabricmc.fabric.api.client.command.v2.ClientCommandManager;
*///?} else
import net.fabricmc.fabric.api.client.command.v2.ClientCommands;
import net.fabricmc.fabric.api.client.command.v2.FabricClientCommandSource;
import net.minecraft.commands.arguments.EntityArgument;

import java.util.function.Supplier;

public final class CommandRegistrar {
    private CommandRegistrar() {}

    public static void register(Supplier<ChatSendService> chat, Runnable openChatScreen) {
        var commands = new ChatCommandTree<FabricClientCommandSource>(chat, openChatScreen,
                //? if <26.1 {
                /*() -> ClientCommandManager.argument("player", EntityArgument.player()));
                *///?} else
                () -> ClientCommands.argument("player", EntityArgument.player()));
        ClientCommandRegistrationCallback.EVENT.register((dispatcher, access) -> dispatcher.register(commands.root()));
    }
}
