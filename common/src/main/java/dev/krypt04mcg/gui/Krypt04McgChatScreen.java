package dev.krypt04mcg.gui;

import dev.krypt04mcg.chat.ChatConversationStore;
import dev.krypt04mcg.chat.ChatSendService;
import dev.krypt04mcg.client.ClientMessages;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphicsExtractor;
//? if <1.20
/*import net.minecraft.client.gui.GuiComponent;*/
//? if <1.20
/*import static dev.krypt04mcg.client.LegacyText.drawLegacyText;*/
import net.minecraft.client.gui.components.AbstractWidget;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.narration.NarrationElementOutput;
import net.minecraft.client.gui.screens.Screen;
//? if >=1.21.9 {
import net.minecraft.client.input.KeyEvent;
import net.minecraft.client.input.MouseButtonEvent;
//?}
import net.minecraft.network.chat.Component;

import java.util.ArrayList;
import java.util.List;

public final class Krypt04McgChatScreen extends Screen {
    private static final int PANEL_COLOR = 0xE812171C;
    private static final int HEADER_COLOR = 0xF01B2730;
    private static final int LIST_COLOR = 0xD91D252D;
    private static final int SELECTED_COLOR = 0xFF2D5F73;
    private static final int OUTGOING_COLOR = 0xFF8DDBA4;
    private static final int INCOMING_COLOR = 0xFFE6EEF7;
    private static final int BUTTON_HEIGHT = 20;
    private static final int MESSAGE_BOTTOM_GAP = 6;

    private final ChatSendService chatSendService;
    private final ChatConversationStore conversationStore;
    private final java.util.function.Consumer<GuiGraphicsExtractor> renderProgress;
    private final List<Target> targets = new ArrayList<>();
    private final List<TargetRowWidget> targetRows = new ArrayList<>();
    private EditBox playerBox;
    private EditBox messageBox;
    private int selectedTarget;
    private int panelX;
    private int panelY;
    private int panelWidth;
    private int panelHeight;
    private int listWidth;
    private int contentX;
    private int contentWidth;
    private int messageY;
    private int listScrollOffset;

    public Krypt04McgChatScreen(ChatSendService chatSendService,
                                java.util.function.Consumer<GuiGraphicsExtractor> renderProgress) {
        super(Component.translatable("text.krypt04mcg.gui.title"));
        this.chatSendService = chatSendService;
        this.conversationStore = chatSendService.history();
        this.renderProgress = renderProgress;
    }

    @Override
    protected void init() {
        loadTargets();
        panelWidth = Math.min(620, width - 32);
        panelHeight = Math.min(320, height - 32);
        panelX = (width - panelWidth) / 2;
        panelY = Math.max(16, (height - panelHeight) / 2);
        listWidth = Math.min(170, Math.max(126, panelWidth / 3));
        contentX = panelX + listWidth + 14;
        contentWidth = panelWidth - listWidth - 28;
        int buttonY = panelY + panelHeight - 8 - BUTTON_HEIGHT;
        messageY = buttonY - BUTTON_HEIGHT - MESSAGE_BOTTOM_GAP;

        addTargetRows();

        playerBox = new EditBox(font, contentX, panelY + 38, contentWidth, 20,
                Component.translatable("text.krypt04mcg.gui.player"));
        playerBox.setMaxLength(32);
        //? if >=1.19.3
        playerBox.setHint(Component.translatable("text.krypt04mcg.gui.player_hint"));
        if (!targets.isEmpty()) {
            selectedTarget = Math.min(selectedTarget, targets.size() - 1);
            playerBox.setValue(targets.get(selectedTarget).inputName());
        }
        addRenderableWidget(playerBox);

        messageBox = new EditBox(font, contentX, messageY, contentWidth, 20,
                Component.translatable("text.krypt04mcg.gui.message"));
        messageBox.setMaxLength(512);
        //? if >=1.19.3
        messageBox.setHint(Component.translatable("text.krypt04mcg.gui.message_hint"));
        addRenderableWidget(messageBox);
        //? if <1.19.4 {
        /*messageBox.setFocus(true);
        *///?} else
        setInitialFocus(messageBox);

        //? if <1.19.3 {
        /*addRenderableWidget(new Button(contentX, buttonY, contentWidth, BUTTON_HEIGHT,
                Component.translatable("text.krypt04mcg.gui.send"), button -> send()));
        *///?} else {
        addRenderableWidget(Button.builder(Component.translatable("text.krypt04mcg.gui.send"), button -> send())
                .bounds(contentX, buttonY, contentWidth, BUTTON_HEIGHT)
                .build());
        //?}
    }

    @Override
    //? if <26.1 {
    /*public void render(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
    *///?} else if <26.4 {
    /*public void extractRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
    *///?} else
    public void extractRenderState(GuiGraphicsExtractor graphics) {
        graphics.fill(panelX, panelY, panelX + panelWidth, panelY + panelHeight, PANEL_COLOR);
        graphics.fill(panelX, panelY, panelX + panelWidth, panelY + 26, HEADER_COLOR);
        graphics.fill(panelX, panelY + 26, panelX + listWidth, panelY + panelHeight, LIST_COLOR);

        Target target = currentTarget();
        String receiver = target.inputName();
        int historyTop = panelY + 78;
        int historyBottom = Math.max(historyTop + 1, messageY - 8);
        graphics.fill(contentX, historyTop, contentX + contentWidth, historyBottom, 0x6A071016);

        //? if >=26.1
        graphics.nextStratum();
        graphics.text(font, title, panelX + 12, panelY + 9, 0xFFE8F3FF, false);
        graphics.text(font, Component.translatable("text.krypt04mcg.gui.players"), panelX + 12, panelY + 36, 0xFFAFC4D6, false);
        graphics.text(font, Component.translatable("text.krypt04mcg.gui.player"), contentX, panelY + 28, 0xFFAFC4D6, false);
        graphics.text(font, Component.translatable("text.krypt04mcg.gui.conversation", receiver.isEmpty() ? "-" : receiver),
                contentX, panelY + 66, 0xFFAFC4D6, false);
        drawHistory(graphics, target, contentX + 8, historyTop + 8, contentWidth - 16, historyBottom - historyTop - 16);

        if (targets.isEmpty()) {
            graphics.text(font, Component.translatable("text.krypt04mcg.gui.no_players"), panelX + 12,
                    panelY + 56, 0xFFD8A657, false);
        }
        //? if <26.1 {
        /*super.render(graphics, mouseX, mouseY, partialTick);
        *///?} else if <26.4 {
        /*super.extractRenderState(graphics, mouseX, mouseY, partialTick);
        *///?} else
        super.extractRenderState(graphics);
        //? if >=26.1
        graphics.nextStratum();
        renderProgress.accept(graphics);
    }

    @Override
    //? if <1.21.9 {
    /*public boolean keyPressed(int key, int scanCode, int modifiers) {
    *///?} else {
    public boolean keyPressed(KeyEvent event) {
        int key = event.key();
    //?}
        if (key == 257 || key == 335) {
            send();
            return true;
        }
        //? if <1.21.9 {
        /*return super.keyPressed(key, scanCode, modifiers);
        *///?} else
        return super.keyPressed(event);
    }

    @Override
    //? if <1.20.2 {
    /*public boolean mouseScrolled(double mouseX, double mouseY, double scrollY) {
    *///?} else
    public boolean mouseScrolled(double mouseX, double mouseY, double scrollX, double scrollY) {
        if (mouseX >= panelX && mouseX <= panelX + listWidth
                && mouseY >= panelY + 26 && mouseY <= panelY + panelHeight) {
            int maxOffset = Math.max(0, targets.size() - visibleTargetRows());
            listScrollOffset = Math.clamp(listScrollOffset - (int) Math.signum(scrollY), 0, maxOffset);
            refreshTargetRows();
            return true;
        }
        //? if <1.20.2 {
        /*return super.mouseScrolled(mouseX, mouseY, scrollY);
        *///?} else
        return super.mouseScrolled(mouseX, mouseY, scrollX, scrollY);
    }

    @Override
    public boolean isPauseScreen() {
        return false;
    }

    private void addTargetRows() {
        targetRows.clear();
        int rowHeight = 20;
        int listX = panelX + 8;
        int listY = panelY + 50;
        for (int i = 0; i < visibleTargetRows(); i++) {
            TargetRowWidget row = new TargetRowWidget(i, listX, listY + i * rowHeight, listWidth - 16, 18);
            targetRows.add(row);
            addRenderableWidget(row);
        }
    }

    private int visibleTargetRows() {
        return Math.max(0, (panelHeight - 64) / 20);
    }

    private void selectTarget(int index) {
        if (index < 0 || index >= targets.size()) {
            return;
        }
        selectedTarget = index;
        ensureSelectedTargetVisible();
        refreshTargetRows();
        playerBox.setValue(targets.get(selectedTarget).inputName());
    }

    private void ensureSelectedTargetVisible() {
        int visibleRows = visibleTargetRows();
        if (selectedTarget < listScrollOffset) {
            listScrollOffset = selectedTarget;
        } else if (selectedTarget >= listScrollOffset + visibleRows) {
            listScrollOffset = selectedTarget - visibleRows + 1;
        }
        listScrollOffset = Math.clamp(listScrollOffset, 0, Math.max(0, targets.size() - visibleRows));
    }

    private void refreshTargetRows() {
        for (TargetRowWidget row : targetRows) {
            row.refresh();
        }
    }

    private void drawHistory(GuiGraphicsExtractor graphics, Target target, int x, int y, int width, int height) {
        if (width <= 0 || height <= 0) return;
        if (target.inputName().isEmpty()) {
            graphics.text(font, Component.translatable("text.krypt04mcg.gui.empty_conversation"), x, y, 0xFF8899A6, false);
            return;
        }
        List<HistoryLine> lines = historyLines(target, width);
        int maxLines = Math.max(1, height / 10);
        int start = Math.max(0, lines.size() - maxLines);
        for (int i = start; i < lines.size(); i++) {
            HistoryLine line = lines.get(i);
            graphics.text(font, line.text(), x, y + (i - start) * 10, line.color(), false);
        }
    }

    private List<HistoryLine> historyLines(Target target, int width) {
        List<HistoryLine> lines = new ArrayList<>();
        List<ChatConversationStore.Entry> entries = target.group()
                ? conversationStore.messagesForGroup(target.name())
                : conversationStore.messagesFor(target.name());
        for (ChatConversationStore.Entry entry : entries) {
            String prefix = entry.outgoing() ? "> " : "< ";
            int color = entry.outgoing() ? OUTGOING_COLOR : INCOMING_COLOR;
            if (entry.author() != null) prefix += entry.author() + ": ";
            for (String wrapped : wrap(prefix + entry.message(), width)) {
                lines.add(new HistoryLine(wrapped, color));
            }
        }
        return lines;
    }

    private List<String> wrap(String text, int maxWidth) {
        List<String> lines = new ArrayList<>();
        String remaining = text;
        String indent = "";
        while (!remaining.isEmpty()) {
            String line = font.plainSubstrByWidth(remaining, Math.max(0, maxWidth - font.width(indent)));
            if (line.isEmpty()) {
                int end = remaining.offsetByCodePoints(0, 1);
                line = remaining.substring(0, end);
            }
            int breakAt = line.lastIndexOf(' ');
            if (breakAt > 0 && breakAt + indent.length() > 2 && line.length() < remaining.length()) {
                line = line.substring(0, breakAt);
            }
            lines.add(indent + line);
            remaining = remaining.substring(line.length()).stripLeading();
            indent = "  ";
        }
        return lines;
    }

    private String truncate(String text, int maxWidth) {
        if (font.width(text) <= maxWidth) {
            return text;
        }
        String suffix = "...";
        return font.plainSubstrByWidth(text, Math.max(1, maxWidth - font.width(suffix))) + suffix;
    }

    private void send() {
        Target target = currentTarget();
        String message = messageBox.getValue().trim();
        if (!target.name().isEmpty() && !message.isEmpty() && chatSendService.send(target.inputName(), message)) {
            rememberTarget(target);
            messageBox.setValue("");
        }
        //? if <1.19.4 {
        /*messageBox.setFocus(true);
        *///?} else
        messageBox.setFocused(true);
    }

    private Target currentTarget() {
        String value = playerBox == null ? "" : playerBox.getValue().trim();
        return value.startsWith("#") ? new Target(value.substring(1), true) : new Target(value, false);
    }

    private void rememberTarget(Target target) {
        if (target.name().isEmpty()) {
            return;
        }
        if (targets.stream().noneMatch(value -> value.sameTarget(target))) {
            targets.add(target);
            targets.sort(Target::compareTo);
            refreshTargetRows();
        }
    }

    private void loadTargets() {
        targets.clear();
        try {
            chatSendService.contacts().forEach(name -> targets.add(new Target(name, false)));
        } catch (java.io.IOException e) {
            ClientMessages.addSystemMessage(Minecraft.getInstance(),
                    Component.literal(ClientMessages.messagePrefix() + " " + e.getMessage()));
        }
        if (chatSendService.hasGroup()) targets.add(new Target(ChatSendService.GROUP, true));
        targets.sort(Target::compareTo);
    }

    private record HistoryLine(String text, int color) {}

    private record Target(String name, boolean group) implements Comparable<Target> {
        private String inputName() {
            return group ? "#" + name : name;
        }

        private boolean sameTarget(Target other) {
            return group == other.group && name.equalsIgnoreCase(other.name);
        }

        @Override
        public int compareTo(Target other) {
            if (group != other.group) {
                return group ? 1 : -1;
            }
            return name.compareToIgnoreCase(other.name);
        }
    }

    private final class TargetRowWidget extends AbstractWidget {
        private final int visibleIndex;

        private TargetRowWidget(int visibleIndex, int x, int y, int width, int height) {
            super(x, y, width, height, Component.empty());
            this.visibleIndex = visibleIndex;
            refresh();
        }

        @Override
        //? if <1.19.4 {
        /*public void renderButton(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
        *///?} else if <26.1 {
        /*public void renderWidget(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
        *///?} else if <26.4 {
        /*protected void extractWidgetRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
        *///?} else
        protected void extractWidgetRenderState(GuiGraphicsExtractor graphics) {
            int targetIndex = targetIndex();
            if (targetIndex >= targets.size()) {
                return;
            }
            boolean selected = targetIndex == selectedTarget;
            //? if <1.19.3 {
            /*int rowX = x;
            int rowY = y;
            *///?} else {
            int rowX = getX();
            int rowY = getY();
            //?}
            //? if <1.19.4 {
            /*boolean hovered = isHovered;
            *///?} else {
            boolean hovered = isHovered();
            //?}
            if (selected || hovered) {
                graphics.fill(rowX, rowY, rowX + getWidth(), rowY + getHeight(), selected ? SELECTED_COLOR : 0x66344952);
            }
            //? if >=26.1
            graphics.nextStratum();
            graphics.text(font, truncate(targets.get(targetIndex).inputName(), getWidth() - 8),
                    rowX + 6, rowY + 5, 0xFFFFFFFF, false);
        }

        @Override
        //? if <1.21.9 {
        /*public void onClick(double mouseX, double mouseY) {
        *///?} else
        public void onClick(MouseButtonEvent event, boolean doubleClick) {
            int targetIndex = targetIndex();
            if (targetIndex < targets.size()) {
                selectTarget(targetIndex);
            }
        }

        @Override
        //? if <1.19.3 {
        /*public void updateNarration(NarrationElementOutput narrationElementOutput) {
        *///?} else
        protected void updateWidgetNarration(NarrationElementOutput narrationElementOutput) {
            defaultButtonNarrationText(narrationElementOutput);
        }

        private void refresh() {
            int targetIndex = targetIndex();
            visible = targetIndex < targets.size();
            setMessage(visible
                    ? Component.translatable("text.krypt04mcg.gui.target", targets.get(targetIndex).inputName())
                    : Component.empty());
        }

        private int targetIndex() {
            return listScrollOffset + visibleIndex;
        }
    }
}
