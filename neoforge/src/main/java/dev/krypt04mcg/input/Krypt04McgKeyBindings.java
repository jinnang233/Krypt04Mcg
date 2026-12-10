package dev.krypt04mcg.input;

import com.mojang.blaze3d.platform.InputConstants;
//? if >=1.21.9
import dev.krypt04mcg.Krypt04McgMod;
//? if <1.20.5 {
/*import net.neoforged.neoforge.event.TickEvent;
*///?} else
import net.neoforged.neoforge.client.event.ClientTickEvent;
import net.neoforged.neoforge.client.event.RegisterKeyMappingsEvent;
import net.neoforged.neoforge.common.NeoForge;
import net.neoforged.bus.api.IEventBus;

import net.minecraft.client.KeyMapping;
//? if >=1.21.9
import net.minecraft.resources.Identifier;
//? if <26.3
/*import org.lwjgl.glfw.GLFW;*/

public final class Krypt04McgKeyBindings {
    //? if <1.21.9 {
    /*private static final String CATEGORY = "key.category.krypt04mcg.krypt04mcg";
    *///?} else {
    private static final KeyMapping.Category CATEGORY = KeyMapping.Category.register(
            Identifier.fromNamespaceAndPath(Krypt04McgMod.MOD_ID, "krypt04mcg")
    );
    //?}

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
            //? if >=1.21.9
            event.registerCategory(CATEGORY);
            event.register(openChatGui);
        });

        //? if <1.20.5 {
        /*NeoForge.EVENT_BUS.addListener((TickEvent.ClientTickEvent event) -> {
            if (event.phase != TickEvent.Phase.END) return;
        *///?} else
        NeoForge.EVENT_BUS.addListener((ClientTickEvent.Post event) -> {
            while (openChatGui.consumeClick()) {
                openChatScreen.run();
            }
        });
    }
}
