package dev.krypt04mcg.config;

import com.terraformersmc.modmenu.api.ConfigScreenFactory;
import com.terraformersmc.modmenu.api.ModMenuApi;
import dev.krypt04mcg.Krypt04McgMod;

public final class Krypt04McgModMenu implements ModMenuApi {
    @Override
    public ConfigScreenFactory<?> getModConfigScreenFactory() {
        return OptionalClothConfig.configScreenFactory(Krypt04McgMod.hasClothConfig())::apply;
    }
}
