package dev.krypt04mcg.input;

import com.mojang.blaze3d.platform.InputConstants;
import dev.krypt04mcg.Krypt04McgMod;
import net.neoforged.neoforge.client.event.ClientTickEvent;
import net.neoforged.neoforge.client.event.RegisterKeyMappingsEvent;
import net.neoforged.neoforge.common.NeoForge;
import net.neoforged.bus.api.IEventBus;

import net.minecraft.client.KeyMapping;
import net.minecraft.resources.Identifier;
//? if <26.3
/*import org.lwjgl.glfw.GLFW;*/

public final class Krypt04McgKeyBindings {
    private static final KeyMapping.Category CATEGORY = KeyMapping.Category.register(
            Identifier.fromNamespaceAndPath(Krypt04McgMod.MOD_ID, "krypt04mcg")
    );

    /**
     * Prevents direct instantiation of this stateless utility.
     */
    private Krypt04McgKeyBindings() {
    }

    /**
     * Registers the supported callbacks and channels for the krypt04 mcg key bindings.
     *
     * @param openChatScreen opens the encrypted chat screen
     * @param modBus the mod bus supplied to this operation
     */
    public static void register(Runnable openChatScreen, IEventBus modBus) {
        KeyMapping openChatGui = new KeyMapping(
                "key.krypt04mcg.open_chat_gui",
                //? if <26.3 {
                /*InputConstants.Type.KEYSYM,
                GLFW.GLFW_KEY_K,
                *///?} else {
                InputConstants.Type.KEYBOARD,
                InputConstants.KEY_K,
                //?}
                CATEGORY
        );
        modBus.addListener((RegisterKeyMappingsEvent event) -> {
            event.registerCategory(CATEGORY);
            event.register(openChatGui);
        });

        NeoForge.EVENT_BUS.addListener((ClientTickEvent.Post event) -> {
            while (openChatGui.consumeClick()) {
                openChatScreen.run();
            }
        });
    }
}
