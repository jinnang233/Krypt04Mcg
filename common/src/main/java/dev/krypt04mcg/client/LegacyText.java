package dev.krypt04mcg.client;

//? if <1.20 {
/*import com.mojang.blaze3d.vertex.PoseStack;
import net.minecraft.client.gui.Font;
import net.minecraft.network.chat.Component;

public final class LegacyText {
    private LegacyText() {}

    public static void drawLegacyText(PoseStack stack, Font font, String text, int x, int y, int color, boolean shadow) {
        if (shadow) font.drawShadow(stack, text, x, y, color);
        else font.draw(stack, text, x, y, color);
    }

    public static void drawLegacyText(PoseStack stack, Font font, Component text, int x, int y, int color, boolean shadow) {
        if (shadow) font.drawShadow(stack, text, x, y, color);
        else font.draw(stack, text, x, y, color);
    }
}
*///?}
