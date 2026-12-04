package dev.krypt04mcg.config;

import me.shedaniel.autoconfig.AutoConfig;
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
    private static final List<Consumer<Krypt04McgConfig>> SAVE_LISTENERS = new ArrayList<>();

    /**
     * Prevents direct instantiation of this stateless utility.
     */
    private ClothConfigBridge() {
    }

    /**
     * Returns the recorded runtime config for the cloth config bridge.
     *
     * @return the result described above
     */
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

    /**
     * Registers save listener for the cloth config bridge.
     *
     * @param listener the listener supplied to this operation
     */
    static void registerSaveListener(Consumer<Krypt04McgConfig> listener) {
        register();
        SAVE_LISTENERS.add(listener);
    }

    static UnaryOperator<Screen> configScreenFactory() {
        load();
        return parent -> AutoConfigClient.getConfigScreen(ClothKrypt04McgConfig.class, parent).get();
    }

    /**
     * Registers the supported callbacks and channels for the cloth config bridge.
     */
    private static void register() {
        if (registered) {
            return;
        }
        AutoConfig.register(ClothKrypt04McgConfig.class, GsonConfigSerializer::new);
        AutoConfig.getConfigHolder(ClothKrypt04McgConfig.class).registerSaveListener((holder, config) -> {
            try {
                var validated = config.toCoreConfig();
                validated.openPgpAlgorithm();
                validated.mlsAlgorithm();
                validated.transportKey();
            } catch (IllegalArgumentException invalid) {
                return InteractionResult.FAIL;
            }
            if (runtimeConfig != null) {
                config.copyTo(runtimeConfig);
                SAVE_LISTENERS.forEach(listener -> listener.accept(runtimeConfig));
            }
            return InteractionResult.SUCCESS;
        });
        registered = true;
    }
}
