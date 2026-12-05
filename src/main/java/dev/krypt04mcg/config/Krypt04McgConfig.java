package dev.krypt04mcg.config;

import dev.krypt04mcg.crypto.MlsChat;
import dev.krypt04mcg.crypto.OpenPgp;

import java.util.HexFormat;

public final class Krypt04McgConfig {
    // Public default. It provides no sender authentication or confidentiality.
    private static final String DEFAULT_KEY = "3cb037ff20756954acdbe25c02376ca20c126607c080fc0e842fcc188d12bc9c";

    public OpenPgp.Algorithm openPgpAlgorithm = OpenPgp.Algorithm.DEFAULT;
    public MlsChat.Algorithm mlsAlgorithm = MlsChat.Algorithm.DEFAULT;
    public String obfuscationKey = "";
    public boolean showProgress = true;
    public boolean showReceiveProgress = true;
    public boolean showSentPlaintext = true;
    public boolean enableConversationHistory = false;
    public boolean enableUpdateCheck = true;
    public boolean showDisclaimerWarning = true;
    public String messagePrefix = "[Krypt04Mcg]";

    public OpenPgp.Algorithm openPgpAlgorithm() {
        if (openPgpAlgorithm == null) throw new IllegalArgumentException("Missing OpenPGP algorithm");
        return openPgpAlgorithm;
    }

    public MlsChat.Algorithm mlsAlgorithm() {
        if (mlsAlgorithm == null) throw new IllegalArgumentException("Missing MLS algorithm");
        return mlsAlgorithm;
    }

    /** Validates the protocol settings and returns the decoded transport key. */
    public byte[] validatedTransportKey() {
        openPgpAlgorithm();
        mlsAlgorithm();
        return transportKey();
    }

    public byte[] transportKey() {
        if (obfuscationKey == null) throw new IllegalArgumentException("Missing obfuscation key");
        String key = obfuscationKey.isBlank() ? DEFAULT_KEY : obfuscationKey.trim();
        if (!key.matches("[0-9a-fA-F]{64}")) {
            throw new IllegalArgumentException("The obfuscation key must contain 64 hexadecimal digits");
        }
        return HexFormat.of().parseHex(key);
    }
}
