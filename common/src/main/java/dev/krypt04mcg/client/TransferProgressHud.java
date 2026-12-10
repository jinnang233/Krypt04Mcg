package dev.krypt04mcg.client;

import dev.krypt04mcg.chat.TransferProgressTracker;
import dev.krypt04mcg.config.Krypt04McgConfig;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphicsExtractor;
//? if <1.20
/*import net.minecraft.client.gui.GuiComponent;*/
//? if <1.20
/*import static dev.krypt04mcg.client.LegacyText.drawLegacyText;*/
import net.minecraft.client.resources.language.I18n;


/** Loader-independent drawing; platform entry points register the HUD layer. */
public final class TransferProgressHud {
    private final TransferProgressTracker tracker;
    private final Krypt04McgConfig config;

    /**
     * Creates a transfer progress hud with the supplied dependencies and initial state.
     *
     * @param tracker the tracker supplied to this operation
     * @param config the config supplied to this operation
     */
    public TransferProgressHud(TransferProgressTracker tracker, Krypt04McgConfig config) {
        this.tracker = tracker;
        this.config = config;
    }

    /**
     * Draws the current view from the available client state.
     *
     * @param graphics the graphics supplied to this operation
     */
    public void render(GuiGraphicsExtractor graphics) {
        Minecraft client = Minecraft.getInstance();
        //? if <26.2 {
        /*boolean guiHidden = client.options.hideGui;
        *///?} else
        boolean guiHidden = client.gui.hud.isHidden();
        if (client.player == null || guiHidden) return;
        //? if <1.20 {
        /*int width = Math.min(220, client.getWindow().getGuiScaledWidth() - 16);
        *///?} else
        int width = Math.min(220, graphics.guiWidth() - 16);
        //? if <1.20 {
        /*int availableRows = Math.min(4, (client.getWindow().getGuiScaledHeight() - 64) / 36);
        *///?} else
        int availableRows = Math.min(4, (graphics.guiHeight() - 64) / 36);
        if (width < 100 || availableRows <= 0) return;
        var rows = new java.util.ArrayList<TransferProgressTracker.Update>();
        if (config.showReceiveProgress) {
            rows.addAll(tracker.snapshot(TransferProgressTracker.Direction.RECEIVE).stream().limit(2).toList());
        }
        if (config.showProgress) {
            rows.addAll(tracker.snapshot(TransferProgressTracker.Direction.SEND).stream().limit(2).toList());
        }
        //? if <1.20 {
        /*int x = client.getWindow().getGuiScaledWidth() - width - 8;
        *///?} else
        int x = graphics.guiWidth() - width - 8;
        int y = 56;
        for (var row : rows.stream().limit(availableRows).toList()) {
            int color = switch (row.status()) {
                case FAILED, TIMED_OUT -> 0xFFF07B79;
                case CANCELLED -> 0xFF99A3AE;
                default -> 0xFF49B5FF;
            };
            graphics.fill(x, y, x + width, y + 34, 0xDD101820);
            graphics.fill(x + 6, y + 27, x + width - 6, y + 31, 0xFF344150);
            int filled = (int) ((long) (width - 12) * row.completed() / row.total());
            if (filled > 0) graphics.fill(x + 6, y + 27, x + 6 + filled, y + 31, color);
            //? if >=26.1
            graphics.nextStratum();
            boolean receiving = row.direction() == TransferProgressTracker.Direction.RECEIVE;
            String titleKey = receiving ? "receive" : "send";
            String title = I18n.get("text.krypt04mcg.progress." + titleKey, row.peer());
            graphics.text(client.font, client.font.plainSubstrByWidth(title, width - 12), x + 6, y + 4, 0xFFFFFFFF, false);
            String counts = row.percent() + "% (" + row.completed() + "/" + row.total() + ")";
            graphics.text(client.font, counts, x + 6, y + 15, 0xFFCAD5DF, false);
            String statusKey = row.status() == TransferProgressTracker.Status.COMPLETE
                    ? titleKey + "_complete" : row.status().name().toLowerCase(java.util.Locale.ROOT);
            String status = client.font.plainSubstrByWidth(I18n.get("text.krypt04mcg.progress." + statusKey),
                    Math.max(0, width - client.font.width(counts) - 24));
            graphics.text(client.font, status, x + width - 6 - client.font.width(status), y + 15, color, false);
            y += 36;
        }
    }
}
