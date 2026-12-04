package dev.krypt04mcg.crypto;

import dev.krypt04mcg.crypto.OpenPgp.Algorithm;
import dev.krypt04mcg.util.SecureFiles;
import dev.krypt04mcg.util.SensitiveFileStore;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/** Owns local OpenPGP keys and the certificates pinned to Minecraft contacts. */
final class OpenPgpKeys {
    private static final int MAX_CERTIFICATE_BYTES = 128 * 1024;

    private final Path root;
    private final Path contacts;
    private final SensitiveFileStore sensitive;
    private final String owner;
    private final BcOpenPGPApi pgp;
    private final Clock clock;
    private OpenPGPKey local;
    private Algorithm localAlgorithm;

    OpenPgpKeys(Path root, String owner, BcOpenPGPApi pgp, Clock clock) throws IOException {
        this.root = root;
        this.owner = owner;
        this.pgp = pgp;
        this.clock = clock;
        contacts = root.resolve("contacts");
        SecureFiles.createPrivateDirectories(root);
        SecureFiles.createPrivateDirectories(contacts);
        sensitive = new SensitiveFileStore(root);
    }

    String exportKey(Algorithm current) throws Exception {
        var certificate = localKey(true, current).toCertificate();
        SecureFiles.atomicWrite(root.resolve("public.asc"),
                certificate.toAsciiArmoredString().getBytes(StandardCharsets.US_ASCII));
        return fingerprint(certificate);
    }

    void importContact(String player, String expectedFingerprint, Algorithm current) throws Exception {
        var certificate = readCertificate(root.resolve("contact.asc"), current);
        if (!fingerprint(certificate).equalsIgnoreCase(expectedFingerprint)) {
            throw new IOException("OpenPGP certificate fingerprint does not match");
        }
        Path target = contactPath(player, current);
        SecureFiles.atomicWrite(target, certificate.toAsciiArmoredString().getBytes(StandardCharsets.US_ASCII));
    }

    boolean hasContact(String player, Algorithm current) {
        return Files.isRegularFile(contactPath(player, current), LinkOption.NOFOLLOW_LINKS);
    }

    List<String> contacts(Algorithm current) throws IOException {
        Path dir = contactsDir(current);
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return List.of();
        try (var files = Files.list(dir)) {
            return files.map(path -> path.getFileName().toString())
                    .filter(name -> name.matches("[a-z0-9_]{1,16}\\.asc"))
                    .map(name -> name.substring(0, name.length() - 4)).toList();
        }
    }

    OpenPGPCertificate readContact(String player, Algorithm current) throws Exception {
        return readCertificate(contactPath(player, current), current);
    }

    OpenPGPKey localKey(boolean create, Algorithm current) throws Exception {
        if (local != null && localAlgorithm == current) return local;
        Path secret = root.resolve(current.secretFileName());
        if (Files.exists(secret, LinkOption.NOFOLLOW_LINKS)) {
            SecureFiles.rejectLinks(secret);
            var loaded = pgp.readKeyOrCertificate().parseKey(sensitive.readString(secret));
            requireHybrid(loaded, current, keyValidityTime());
            local = loaded;
            localAlgorithm = current;
            return loaded;
        }
        if (!create) return null;
        OpenPGPKey generated = current.generateKey(pgp, owner, Date.from(clock.instant()));
        sensitive.writeDurableString(secret, generated.toAsciiArmoredString());
        local = generated;
        localAlgorithm = current;
        return generated;
    }

    private OpenPGPCertificate readCertificate(Path path, Algorithm current) throws Exception {
        SecureFiles.rejectLinks(path);
        try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = input.readNBytes(MAX_CERTIFICATE_BYTES + 1);
            if (bytes.length > MAX_CERTIFICATE_BYTES) throw new IOException("OpenPGP certificate is too large");
            var certificate = pgp.readKeyOrCertificate().parseCertificate(bytes);
            requireHybrid(certificate, current, keyValidityTime());
            return certificate;
        }
    }

    Date keyValidityTime() {
        return Date.from(clock.instant().plus(OpenPgp.CLOCK_SKEW));
    }

    private static void requireHybrid(OpenPGPCertificate certificate, Algorithm current, Date now) throws IOException {
        var primary = certificate.getPrimaryKey();
        if (primary.getVersion() != 6 || primary.getAlgorithm() != current.signingTag()
                || certificate.getSigningKeys(now).stream().noneMatch(key -> key.getVersion() == 6 && key.getAlgorithm() == current.signingTag())
                || certificate.getEncryptionKeys(now).stream().noneMatch(key -> key.getVersion() == 6 && key.getAlgorithm() == current.encryptionTag())) {
            throw new IOException("Expected a v6 RFC 9980 hybrid certificate (" + current + ")");
        }
    }

    private Path contactsDir(Algorithm current) {
        return current == Algorithm.DEFAULT ? contacts : contacts.resolve(current.name().toLowerCase(Locale.ROOT));
    }

    private Path contactPath(String player, Algorithm current) {
        if (!player.matches("[A-Za-z0-9_]{1,16}")) throw new IllegalArgumentException("Expected a Minecraft player name");
        return contactsDir(current).resolve(player.toLowerCase(Locale.ROOT) + ".asc");
    }

    private static String fingerprint(OpenPGPCertificate certificate) {
        return HexFormat.of().withUpperCase().formatHex(certificate.getFingerprint());
    }
}
