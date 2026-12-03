package dev.krypt04mcg.config;

import me.shedaniel.autoconfig.ConfigData;
import me.shedaniel.autoconfig.annotation.Config;

@Config(name = "krypt04mcg-v2")
public final class ClothKrypt04McgConfig implements ConfigData {
    public String obfuscationKey = "";
    public boolean showProgress = true;
    public boolean showSentPlaintext = true;
    public boolean enableConversationHistory = false;
    public boolean enableUpdateCheck = true;
    public boolean showDisclaimerWarning = true;
    public String messagePrefix = "[Krypt04Mcg]";

    public Krypt04McgConfig toCoreConfig() {
        var config = new Krypt04McgConfig();
        copyTo(config);
        return config;
    }

    public void copyTo(Krypt04McgConfig config) {
        config.obfuscationKey = obfuscationKey;
        config.showProgress = showProgress;
        config.showSentPlaintext = showSentPlaintext;
        config.enableConversationHistory = enableConversationHistory;
        config.enableUpdateCheck = enableUpdateCheck;
        config.showDisclaimerWarning = showDisclaimerWarning;
        config.messagePrefix = messagePrefix;
    }
}
