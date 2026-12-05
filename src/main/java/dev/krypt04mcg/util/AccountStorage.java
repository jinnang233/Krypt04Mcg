package dev.krypt04mcg.util;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.UUID;

public final class AccountStorage {
    private AccountStorage() {}

    public static Path resolve(Path base, String owner, UUID uuid) throws IOException {
        UUID account = uuid == null
                ? UUID.nameUUIDFromBytes(("OfflinePlayer:" + owner).getBytes(StandardCharsets.UTF_8))
                : uuid;
        Path root = base.resolve("accounts").resolve(account.toString());
        SecureFiles.createPrivateDirectories(root);
        return root;
    }
}
