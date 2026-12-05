package dev.krypt04mcg.command;

import com.mojang.brigadier.StringReader;
import com.mojang.brigadier.context.CommandContext;
import com.mojang.brigadier.exceptions.CommandSyntaxException;
import com.mojang.brigadier.exceptions.SimpleCommandExceptionType;
import net.minecraft.client.Minecraft;
import net.minecraft.network.chat.Component;

final class PlayerArgument {
    private static final SimpleCommandExceptionType EXPECTED_PLAYER =
            new SimpleCommandExceptionType(Component.translatable("argument.entity.notfound.player"));

    private PlayerArgument() {}

    static String name(CommandContext<?> context) throws CommandSyntaxException {
        // EntityArgument provides vanilla parsing and suggestions. Resolving its selector
        // against a server level is unavailable to client commands.
        for (var node : context.getNodes()) {
            if (!"player".equals(node.getNode().getName())) continue;
            var range = node.getRange();
            String raw = context.getInput().substring(range.getStart(), range.getEnd());
            if ("@s".equals(raw)) return Minecraft.getInstance().getUser().getName();

            var reader = new StringReader(raw);
            String name = reader.readString();
            if (!reader.canRead() && name.matches("[A-Za-z0-9_]{1,16}")) return name;
            break;
        }
        throw EXPECTED_PLAYER.create();
    }
}
