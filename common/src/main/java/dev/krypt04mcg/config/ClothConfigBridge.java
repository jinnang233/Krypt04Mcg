package dev.krypt04mcg.config;

import me.shedaniel.autoconfig.AutoConfig;
//? if >=1.21.11
import me.shedaniel.autoconfig.AutoConfigClient;
import me.shedaniel.autoconfig.ConfigHolder;
import me.shedaniel.autoconfig.serializer.GsonConfigSerializer;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.world.InteractionResult;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

final class ClothConfigBridge {
    private static boolean registered;
    private static Krypt04McgConfig runtimeConfig;
    private static final List<Consumer<byte[]>> SAVE_LISTENERS = new ArrayList<>();

    private ClothConfigBridge() {}

    static Krypt04McgConfig load() {
        register();
        ConfigHolder<ClothKrypt04McgConfig> holder = AutoConfig.getConfigHolder(ClothKrypt04McgConfig.class);
        if (runtimeConfig == null) {
            runtimeConfig = holder.getConfig().toCoreConfig();
        } else {
            holder.getConfig().copyTo(runtimeConfig);
        }
        return runtimeConfig;
    }

    static void registerSaveListener(Consumer<byte[]> listener) {
        register();
        SAVE_LISTENERS.add(listener);
    }

    static UnaryOperator<Screen> configScreenFactory() {
        load();
        //? if <1.21.11 {
        /*return parent -> AutoConfig.getConfigScreen(ClothKrypt04McgConfig.class, parent).get();
        *///?} else
        return parent -> AutoConfigClient.getConfigScreen(ClothKrypt04McgConfig.class, parent).get();
    }

    private static void register() {
        if (registered) {
            return;
        }
        AutoConfig.register(ClothKrypt04McgConfig.class, GsonConfigSerializer::new);
        AutoConfig.getConfigHolder(ClothKrypt04McgConfig.class).registerSaveListener((holder, config) -> {
            byte[] transportKey;
            try {
                transportKey = config.toCoreConfig().validatedTransportKey();
            } catch (IllegalArgumentException invalid) {
                return InteractionResult.FAIL;
            }
            if (runtimeConfig != null) {
                config.copyTo(runtimeConfig);
                SAVE_LISTENERS.forEach(listener -> listener.accept(transportKey));
            }
            return InteractionResult.SUCCESS;
        });
        registered = true;
    }
}
