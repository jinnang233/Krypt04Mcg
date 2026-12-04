package dev.krypt04mcg.config;

import net.minecraft.client.gui.screens.Screen;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.function.Consumer;
import java.util.function.UnaryOperator;

public final class OptionalClothConfig {
    private static final Logger LOGGER = LoggerFactory.getLogger("krypt04mcg");

    private OptionalClothConfig() {}

    public static Krypt04McgConfig loadOrDefault(boolean installed) {
        if (!installed) {
            LOGGER.info("Cloth Config is not installed; using default Krypt04Mcg settings");
            return new Krypt04McgConfig();
        }
        try {
            return ClothConfigBridge.load();
        } catch (LinkageError e) {
            LOGGER.warn("Unable to load Krypt04Mcg settings from Cloth Config; using defaults", e);
            return new Krypt04McgConfig();
        }
    }

    public static void registerSaveListener(boolean installed, Consumer<Krypt04McgConfig> listener) {
        if (!installed) return;
        try {
            ClothConfigBridge.registerSaveListener(listener);
        } catch (LinkageError e) {
            LOGGER.warn("Unable to register Krypt04Mcg Cloth Config save listener", e);
        }
    }

    public static UnaryOperator<Screen> configScreenFactory(boolean installed) {
        if (!installed) return parent -> null;
        try {
            return ClothConfigBridge.configScreenFactory();
        } catch (LinkageError e) {
            LOGGER.warn("Unable to create Krypt04Mcg Cloth Config screen", e);
            return parent -> null;
        }
    }
}
