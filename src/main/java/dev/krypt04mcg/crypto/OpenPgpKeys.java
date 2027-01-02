package dev.krypt04mcg.crypto;

import dev.krypt04mcg.crypto.OpenPgp.Algorithm;
import dev.krypt04mcg.util.SecureFiles;
import dev.krypt04mcg.util.SensitiveFileStore;
import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.PacketTags;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.util.Date;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;

/** Owns local OpenPGP keys and the certificates pinned to Minecraft contacts. */
final class OpenPgpKeys {
    private final Path root;
    private final Path pinned;
    private final List<Path> legacyDirs;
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
        Path contacts = root.resolve("contacts");
        pinned = contacts.resolve("pinned");
        legacyDirs = java.util.Arrays.stream(Algorithm.values())
                .map(profile -> profile == Algorithm.DEFAULT ? contacts
                        : contacts.resolve(profile.name().toLowerCase(Locale.ROOT))).toList();
        SecureFiles.createPrivateDirectories(root);
        SecureFiles.createPrivateDirectories(contacts);
        SecureFiles.createPrivateDirectories(pinned);
        sensitive = new SensitiveFileStore(root);
    }

    String exportKey(Algorithm current) throws Exception {
        var certificate = localKey(true, current).toCertificate();
        SecureFiles.atomicWrite(root.resolve("public.asc"),
                certificate.toAsciiArmoredString().getBytes(StandardCharsets.US_ASCII));
        return fingerprint(certificate);
    }

    byte[] publicCertificate(Algorithm current) throws Exception {
        return localKey(true, current).toCertificate().getEncoded();
    }

    String sharedFingerprint(byte[] bytes) throws Exception {
        return fingerprint(readSharedCertificate(bytes).certificate());
    }

    boolean importSharedContact(String player, String expectedFingerprint, byte[] bytes,
                                boolean replace) throws Exception {
        return pinContact(player, expectedFingerprint, readSharedCertificate(bytes).certificate(), replace);
    }

    void importContact(String player, String expectedFingerprint) throws Exception {
        var certificate = readCertificate(root.resolve("contact.asc"));
        pinContact(player, expectedFingerprint, certificate.certificate(), true);
    }

    private boolean pinContact(String player, String expectedFingerprint, OpenPGPCertificate certificate,
                               boolean replace) throws Exception {
        if (!fingerprint(certificate).equalsIgnoreCase(expectedFingerprint)) {
            throw new IOException("OpenPGP certificate fingerprint does not match");
        }
        Path target = pinned.resolve(fileName(player));
        byte[] armored = certificate.toAsciiArmoredString().getBytes(StandardCharsets.US_ASCII);
        if (armored.length > OpenPgp.MAX_CERTIFICATE_BYTES) throw new IOException("OpenPGP certificate is too large");
        Path lockFile = pinned.getParent().resolve(".import.lock");
        // Keep the existence check and write together across clients sharing the account directory.
        synchronized (OpenPgpKeys.class) {
            SecureFiles.rejectLinks(lockFile);
            try (var channel = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                    LinkOption.NOFOLLOW_LINKS);
                 var lock = channel.lock()) {
                if (!replace && hasContact(player)) return false;
                SecureFiles.atomicWrite(target, armored);
                return true;
            }
        }
    }

    boolean hasContact(String player) {
        String name = fileName(player);
        return !Files.notExists(pinned.resolve(name), LinkOption.NOFOLLOW_LINKS)
                || legacyDirs.stream().anyMatch(dir -> !Files.notExists(dir.resolve(name), LinkOption.NOFOLLOW_LINKS));
    }

    List<String> contacts() throws IOException {
        var names = new LinkedHashSet<String>();
        names.addAll(namesIn(pinned));
        for (Path dir : legacyDirs) names.addAll(namesIn(dir));
        return List.copyOf(names);
    }

    private List<String> namesIn(Path dir) throws IOException {
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return List.of();
        try (var files = Files.list(dir)) {
            return files.map(path -> path.getFileName().toString())
                    .filter(name -> name.matches("[a-z0-9_]{1,16}\\.asc"))
                    .map(name -> name.substring(0, name.length() - 4)).toList();
        }
    }

    record Contact(OpenPGPCertificate certificate, Algorithm profile) {}

    Contact readContact(String player) throws Exception {
        String name = fileName(player);
        Path target = pinned.resolve(name);
        if (!Files.notExists(target, LinkOption.NOFOLLOW_LINKS)) return readCertificate(target);

        // Never choose between old pins based on the local secret key or directory order.
        Path legacy = null;
        for (Path dir : legacyDirs) {
            Path candidate = dir.resolve(name);
            if (Files.notExists(candidate, LinkOption.NOFOLLOW_LINKS)) continue;
            if (legacy != null) throw new IOException("Multiple legacy pins for " + player + ". Verify and re-import.");
            legacy = candidate;
        }
        if (legacy == null) throw new IOException("Missing certificate for " + player);
        return readCertificate(legacy);
    }

    OpenPGPKey localKey(boolean create, Algorithm current) throws Exception {
        if (local != null && localAlgorithm == current) return local;
        Path secret = root.resolve(current.secretFileName());
        if (Files.exists(secret, LinkOption.NOFOLLOW_LINKS)) {
            SecureFiles.rejectLinks(secret);
            var loaded = pgp.readKeyOrCertificate().parseKey(sensitive.readString(secret));
            if (!matches(loaded, current, keyValidityTime())) throw new IOException("Unexpected local OpenPGP profile");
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

    private Contact readCertificate(Path path) throws Exception {
        SecureFiles.rejectLinks(path);
        try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            return parseCertificate(input.readNBytes(OpenPgp.MAX_CERTIFICATE_BYTES + 1));
        }
    }

    private Contact readSharedCertificate(byte[] bytes) throws Exception {
        var packets = BCPGInputStream.wrap(new ByteArrayInputStream(bytes));
        if (packets.nextPacketTag() != PacketTags.PUBLIC_KEY) {
            throw new IOException("Expected a binary OpenPGP public certificate");
        }
        return parseCertificate(bytes);
    }

    private Contact parseCertificate(byte[] bytes) throws Exception {
        if (bytes.length > OpenPgp.MAX_CERTIFICATE_BYTES) throw new IOException("OpenPGP certificate is too large");
        var certificate = pgp.readKeyOrCertificate().parseCertificate(bytes);
        Date now = keyValidityTime();
        for (Algorithm profile : Algorithm.values()) {
            if (matches(certificate, profile, now)) return new Contact(certificate, profile);
        }
        throw new IOException("Unsupported OpenPGP v6 certificate");
    }

    Date keyValidityTime() {
        return Date.from(clock.instant().plus(OpenPgp.CLOCK_SKEW));
    }

    private static boolean matches(OpenPGPCertificate certificate, Algorithm profile, Date now) {
        var primary = certificate.getPrimaryKey();
        return primary.getVersion() == 6 && primary.getAlgorithm() == profile.signingTag()
                && certificate.getSigningKeys(now).stream().anyMatch(key ->
                        key.getVersion() == 6 && key.getAlgorithm() == profile.signingTag())
                && certificate.getEncryptionKeys(now).stream().anyMatch(key ->
                        key.getVersion() == 6 && key.getAlgorithm() == profile.encryptionTag());
    }

    private static String fileName(String player) {
        if (!player.matches("[A-Za-z0-9_]{1,16}")) throw new IllegalArgumentException("Expected a Minecraft player name");
        return player.toLowerCase(Locale.ROOT) + ".asc";
    }

    private static String fingerprint(OpenPGPCertificate certificate) {
        return HexFormat.of().withUpperCase().formatHex(certificate.getFingerprint());
    }
}
