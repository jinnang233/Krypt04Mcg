package dev.krypt04mcg.config;

import dev.krypt04mcg.crypto.MlsChat;
import dev.krypt04mcg.crypto.OpenPgp;
import me.shedaniel.autoconfig.ConfigData;
import me.shedaniel.autoconfig.annotation.Config;
import me.shedaniel.autoconfig.annotation.ConfigEntry;

@Config(name = "krypt04mcg-v2")
public final class ClothKrypt04McgConfig implements ConfigData {
    @ConfigEntry.Gui.EnumHandler(option = ConfigEntry.Gui.EnumHandler.EnumDisplayOption.DROPDOWN)
    public OpenPgp.Algorithm openPgpAlgorithm = OpenPgp.Algorithm.DEFAULT;
    @ConfigEntry.Gui.EnumHandler(option = ConfigEntry.Gui.EnumHandler.EnumDisplayOption.DROPDOWN)
    public MlsChat.Algorithm mlsAlgorithm = MlsChat.Algorithm.DEFAULT;
    public String obfuscationKey = "";
    public boolean showProgress = true;
    public boolean showReceiveProgress = true;
    public boolean showSentPlaintext = true;
    public boolean enableConversationHistory = false;
    public boolean enableUpdateCheck = true;
    public boolean showDisclaimerWarning = true;
    public String messagePrefix = "[Krypt04Mcg]";

    @Override
    public void validatePostLoad() throws ValidationException {
        if (openPgpAlgorithm == null) {
            throw new ValidationException("Unsupported OpenPGP algorithm");
        }
        if (mlsAlgorithm == null) {
            throw new ValidationException("Unsupported MLS algorithm");
        }
    }

    public Krypt04McgConfig toCoreConfig() {
        var config = new Krypt04McgConfig();
        copyTo(config);
        return config;
    }

    public void copyTo(Krypt04McgConfig config) {
        config.openPgpAlgorithm = openPgpAlgorithm;
        config.mlsAlgorithm = mlsAlgorithm;
        config.obfuscationKey = obfuscationKey;
        config.showProgress = showProgress;
        config.showReceiveProgress = showReceiveProgress;
        config.showSentPlaintext = showSentPlaintext;
        config.enableConversationHistory = enableConversationHistory;
        config.enableUpdateCheck = enableUpdateCheck;
        config.showDisclaimerWarning = showDisclaimerWarning;
        config.messagePrefix = messagePrefix;
    }
}
